import re
import subprocess
from dataclasses import dataclass

from app.config import get_settings
from app.repo.loader import IngestedRepo
from app.schemas import Finding, Severity

LANGUAGES = {
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cs": "c_sharp",
    ".go": "go",
    ".h": "c",
    ".hpp": "cpp",
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".json": "json",
    ".kt": "kotlin",
    ".md": "markdown",
    ".mdx": "markdown",
    ".php": "php",
    ".py": "python",
    ".rb": "ruby",
    ".rst": "markdown",
    ".rs": "rust",
    ".scala": "scala",
    ".sh": "bash",
    ".sql": "sql",
    ".swift": "swift",
    ".toml": "toml",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".txt": "markdown",
    ".vue": "vue",
    ".xml": "xml",
    ".yaml": "yaml",
    ".yml": "yaml",
}
LOOP_TYPES = {
    "do_statement",
    "for_in_statement",
    "for_statement",
    "for_stmt",
    "while_statement",
    "while_stmt",
}
CALL_TYPES = {"call", "call_expression", "call_expression_with_type_arguments"}
FUNCTION_TYPES = {
    "function_definition",
    "function_declaration",
    "function_item",
    "method_definition",
    "method_declaration",
}
SYMBOL_TYPES = FUNCTION_TYPES | {
    "class_declaration",
    "class_definition",
    "enum_declaration",
    "interface_declaration",
    "struct_item",
    "trait_item",
}
SLOW_CALLS = {
    "execute",
    "executemany",
    "fetch",
    "get",
    "post",
    "put",
    "query",
    "request",
    "send",
}
GROWING_CALLS = {"add", "append", "extend", "push", "put"}
SORT_CALLS = {"sort", "sorted"}
SEARCH_STOPWORDS = {
    "about",
    "and",
    "are",
    "bug",
    "bugs",
    "code",
    "complexity",
    "does",
    "explain",
    "find",
    "for",
    "from",
    "function",
    "how",
    "in",
    "is",
    "it",
    "my",
    "of",
    "on",
    "please",
    "review",
    "security",
    "show",
    "summary",
    "that",
    "the",
    "this",
    "to",
    "what",
    "when",
    "where",
    "which",
    "why",
}


@dataclass
class RepoIndex:
    findings: list[Finding]
    skipped: list[str]
    symbols: dict[str, list[dict[str, object]]]


def _text(node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _descendants(node):
    stack = list(reversed(node.children))
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _callee_name(node, source: bytes) -> str:
    callee = node.child_by_field_name("function") or node.child_by_field_name("name")
    text = _text(callee, source) if callee is not None else _text(node, source).split("(", 1)[0]
    return text.rsplit(".", 1)[-1].strip()


def _finding(
    relative: str,
    source: bytes,
    node,
    explanation: str,
    *,
    severity: Severity = Severity.MEDIUM,
    big_o_time: str | None = None,
    big_o_space: str | None = None,
    what: str | None = None,
    how: str | None = None,
) -> Finding:
    lines = source.decode("utf-8", errors="replace").splitlines()
    line_start = node.start_point.row + 1
    line_end = max(line_start, node.end_point.row + 1)
    evidence = "\n".join(lines[max(0, line_start - 2) : min(len(lines), line_end + 1)])
    return Finding(
        file=relative,
        line_start=line_start,
        line_end=line_end,
        evidence_snippet=evidence[:2000],
        severity=severity,
        explanation=explanation,
        category="complexity",
        big_o_time=big_o_time,
        big_o_space=big_o_space,
        what=what,
        where=f"{relative}:{line_start}",
        how=how,
    )


def _enclosing_loop_depth(node) -> int:
    depth = 0
    parent = node.parent
    while parent is not None:
        if parent.type in LOOP_TYPES:
            depth += 1
        parent = parent.parent
    return depth


def _complexity_findings(relative: str, source: bytes, root) -> list[Finding]:
    nodes = list(_walk(root))
    findings: list[Finding] = []
    for node in nodes:
        if node.type in LOOP_TYPES and _enclosing_loop_depth(node):
            findings.append(
                _finding(
                    relative,
                    source,
                    node,
                    "This loop is nested inside another loop; runtime can grow with the product "
                    "of both iteration counts.",
                    big_o_time="O(n*m)",
                    big_o_space="O(1) auxiliary",
                    what="Nested iteration over two input dimensions.",
                    how="Reduce repeated work, pre-index lookups, or combine the traversals.",
                )
            )
        if node.type in CALL_TYPES:
            name = _callee_name(node, source).lower()
            loop_depth = _enclosing_loop_depth(node)
            if name in SLOW_CALLS and loop_depth:
                findings.append(
                    _finding(
                        relative,
                        source,
                        node,
                        f"`{name}` is called inside a loop and may repeat I/O for each iteration.",
                        severity=Severity.HIGH,
                        big_o_time="O(n) calls, plus I/O latency per iteration",
                        big_o_space="O(1) auxiliary",
                        what="Repeated database or network work.",
                        how="Batch the operation or move it outside the loop when semantics allow.",
                    )
                )
            elif name in GROWING_CALLS and loop_depth:
                findings.append(
                    _finding(
                        relative,
                        source,
                        node,
                        f"`{name}` grows a collection inside a loop, so memory use scales with "
                        "the number of iterations.",
                        big_o_time="O(n)",
                        big_o_space="O(n) for the growing collection",
                        what="A collection receives one or more entries per loop iteration.",
                        how="Stream results or avoid retaining values that are no longer needed.",
                    )
                )
            elif name in SORT_CALLS:
                findings.append(
                    _finding(
                        relative,
                        source,
                        node,
                        "Sorting requires O(n log n) time and may allocate O(n) auxiliary space.",
                        big_o_time="O(n log n)",
                        big_o_space="O(n) typical auxiliary space",
                        what="Comparison-based sorting of the input collection.",
                        how=(
                            "Avoid sorting if order is unnecessary, or use a bounded "
                            "selection strategy."
                        ),
                    )
                )

    for function in (node for node in nodes if node.type in FUNCTION_TYPES):
        name_node = function.child_by_field_name("name")
        if name_node is None:
            continue
        function_name = _text(name_node, source)
        for node in _descendants(function):
            if node.type in CALL_TYPES and _callee_name(node, source) == function_name:
                findings.append(
                    _finding(
                        relative,
                        source,
                        node,
                        f"`{function_name}` calls itself; runtime depends on recursion depth "
                        "and may exhaust the call stack.",
                        severity=Severity.MEDIUM,
                        big_o_time="Input-dependent; recurrence not statically determined",
                        big_o_space="O(recursion depth)",
                        what=f"Recursive invocation of `{function_name}`.",
                        how=(
                            "Prove a strict decreasing measure and bounded depth, or use iteration."
                        ),
                    )
                )
                break
    return findings


def index_repo(repo: IngestedRepo) -> RepoIndex:
    try:
        from tree_sitter_language_pack import Pack
    except ImportError:
        return RepoIndex([], ["tree-sitter: native parser import failed (ImportError)"], {})
    pack = Pack.new()
    findings: list[Finding] = []
    max_findings = get_settings().max_static_findings
    skipped: list[str] = []
    symbols: dict[str, list[dict[str, object]]] = {}
    parser_cache = {}
    for relative in repo.files:
        path = repo.root / relative
        suffix = path.suffix.lower()
        language = LANGUAGES.get(suffix)
        if language is None:
            continue
        try:
            parser = parser_cache.setdefault(language, pack.parser(language))
            source = path.read_bytes()
            tree = parser.parse(source)
        except (OSError, ValueError, RuntimeError) as error:
            skipped.append(f"tree-sitter:{relative}:{type(error).__name__}")
            continue
        if tree is None or tree.root_node.has_error:
            skipped.append(f"tree-sitter-parse:{relative}")
            continue
        nodes = list(_walk(tree.root_node))
        if len(findings) < max_findings:
            findings.extend(
                _complexity_findings(relative, source, tree.root_node)[
                    : max_findings - len(findings)
                ]
            )
        file_symbols = []
        for node in nodes:
            if node.type not in SYMBOL_TYPES:
                continue
            name_node = node.child_by_field_name("name")
            if name_node is None:
                continue
            file_symbols.append(
                {
                    "name": _text(name_node, source),
                    "kind": node.type,
                    "line": node.start_point.row + 1,
                }
            )
        if file_symbols:
            symbols[relative] = file_symbols[:200]
    return RepoIndex(findings, skipped, symbols)


def search_repo(repo: IngestedRepo, query: str) -> tuple[list[str], bool]:
    terms = [
        term
        for term in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", query)
        if term.lower() not in SEARCH_STOPWORDS
    ]
    pattern = "|".join(dict.fromkeys(terms[:8]))
    if not pattern:
        return [], False
    command = [
        "rg",
        "-n",
        "-m",
        "1",
        "--max-columns",
        "300",
        "--max-columns-preview",
        "-e",
        pattern,
        ".",
    ]
    result = subprocess.run(
        command,
        cwd=repo.root,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if result.returncode not in {0, 1}:
        raise RuntimeError(f"rg search failed: {result.stderr[-500:].strip()}")
    max_lines = get_settings().max_rg_lines
    lines = result.stdout.splitlines()
    return lines[:max_lines], len(lines) > max_lines
