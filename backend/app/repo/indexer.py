import re
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path

from app.config import get_settings
from app.repo.loader import IngestedRepo
from app.schemas import Finding, Severity

LANGUAGES = {
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cs": "c_sharp",
    ".cjs": "javascript",
    ".cts": "typescript",
    ".go": "go",
    ".h": "c",
    ".hpp": "cpp",
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".json": "json",
    ".kt": "kotlin",
    ".mjs": "javascript",
    ".mts": "typescript",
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

# The eight required languages. JavaScript and TypeScript are detected separately
# (tsx is its own grammar) but share the same analysis infrastructure.
REQUIRED_LANGUAGES = {
    "python",
    "javascript",
    "typescript",
    "tsx",
    "java",
    "c",
    "cpp",
    "go",
    "rust",
}

# Loop node types across the required grammars (verified against upstream node-types.json):
#   python: for_statement/while_statement | js/ts: for_statement/for_in_statement/while_statement
#   java: for_statement/enhanced_for_statement/while_statement/do_statement
#   c/cpp: for_statement/while_statement/do_statement | go: for_statement
#   rust: for_expression/while_expression/loop_expression
LOOP_TYPES = {
    "do_statement",
    "enhanced_for_statement",
    "for_expression",
    "for_in_statement",
    "for_statement",
    "for_stmt",
    "loop_expression",
    "while_expression",
    "while_statement",
    "while_stmt",
}
CALL_TYPES = {
    "call",
    "call_expression",
    "call_expression_with_type_arguments",
    "method_invocation",
}
FUNCTION_TYPES = {
    "function_definition",
    "function_declaration",
    "function_item",
    "generator_function_declaration",
    "method_definition",
    "method_declaration",
}
SYMBOL_TYPES = FUNCTION_TYPES | {
    "class_declaration",
    "class_definition",
    "class_specifier",
    "enum_declaration",
    "interface_declaration",
    "struct_item",
    "struct_specifier",
    "trait_item",
}
# Database / network style calls worth flagging when they repeat per loop iteration.
SLOW_CALLS = {
    "delete",
    "download",
    "exec_command",
    "execute",
    "executemany",
    "fetch",
    "fetchall",
    "fetchmany",
    "fetchone",
    "get",
    "http_get",
    "http_post",
    "post",
    "put",
    "query",
    "request",
    "send",
}
# Calls that append to a growing collection (memory scales with iterations).
GROWING_CALLS = {
    "add",
    "add_all",
    "append",
    "collect",
    "concat",
    "emplace_back",
    "extend",
    "extend_from_slice",
    "insert",
    "push",
    "push_back",
    "put",
    "put_if_absent",
    "setdefault",
    "unshift",
}
# Sorting calls per ecosystem: .sort()/sorted(), Arrays.sort, std::sort, qsort,
# sort.Slice/sort.Strings, slices.Sort, toSorted(), sort_unstable().
SORT_CALLS = {
    "qsort",
    "slice",
    "sorted",
    "sort",
    "sort_by",
    "sort_by_key",
    "sort_unstable",
    "sort_unstable_by",
    "strings",
    "tosorted",
}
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
    parsed: int = 0


def detect_language(path: str | Path) -> str | None:
    """Detect the language of a file from its suffix; None for unsupported files."""
    return LANGUAGES.get(Path(path).suffix.lower())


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
    confidence: str | None = None,
    assumptions: str | None = None,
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
        confidence=confidence,
        assumptions=assumptions,
    )


def _enclosing_loops(node) -> list:
    """Loops enclosing this node, nearest first."""
    loops = []
    parent = node.parent
    while parent is not None:
        if parent.type in LOOP_TYPES:
            loops.append(parent)
        parent = parent.parent
    return loops


def _normalize(text: str) -> str:
    return " ".join(text.split())


def _loop_bound(node, source: bytes) -> str:
    """Best-effort expression the loop iterates over (iterable, or loop condition bound).

    Falls back to the first header line when the grammar exposes no usable field.
    """
    for field_name in ("right", "iterable", "value", "sequence"):
        child = node.child_by_field_name(field_name)
        if child is not None:
            text = _normalize(_text(child, source))
            if text:
                return text
    condition = node.child_by_field_name("condition")
    if condition is not None:
        text = _normalize(_text(condition, source))
        match = re.search(r"(?:<=|>=|==|!=|<|>)\s*(.+)$", text)
        if match:
            return _normalize(match.group(1))
        return text
    return _normalize(_text(node, source).split("\n", 1)[0])


def _complexity_findings(relative: str, source: bytes, root) -> list[Finding]:
    nodes = list(_walk(root))
    findings: list[Finding] = []
    for node in nodes:
        if node.type in LOOP_TYPES:
            enclosing = _enclosing_loops(node)
            if enclosing:
                outer = enclosing[0]
                inner_bound = _loop_bound(node, source)
                outer_bound = _loop_bound(outer, source)
                same_input = bool(inner_bound) and inner_bound == outer_bound
                if same_input:
                    findings.append(
                        _finding(
                            relative,
                            source,
                            node,
                            "Nested iteration over the same input: this loop is nested inside "
                            f"another loop iterating the same bound (`{inner_bound}`); runtime "
                            "grows quadratically with that input.",
                            big_o_time="Estimated O(n^2) over the shared input",
                            big_o_space="O(1) auxiliary",
                            what="Both loops walk the same collection or bound.",
                            how="Pre-index the inner lookup, memoise repeated work, or merge the "
                            "two traversals into one pass.",
                            confidence="high",
                            assumptions="Both loops share the bound "
                            f"`{inner_bound}`; assumes no early exit, break, or index reuse "
                            "escapes the product. Static estimate from loop structure, not a "
                            "mathematically proven bound.",
                        )
                    )
                else:
                    findings.append(
                        _finding(
                            relative,
                            source,
                            node,
                            "Nested iteration over independent inputs; runtime can grow with "
                            "the product of both iteration counts.",
                            big_o_time="Estimated O(n*m) over independent iteration counts",
                            big_o_space="O(1) auxiliary",
                            what="Nested iteration over two input dimensions.",
                            how="Reduce repeated work, pre-index lookups, or combine the "
                            "traversals.",
                            confidence="medium",
                            assumptions="Inner bound `"
                            + (inner_bound or "unknown")
                            + "` differs from outer bound `"
                            + (outer_bound or "unknown")
                            + "`; assumes both loops run to completion and the iteration counts "
                            "are independent. Static estimate, not a proven bound.",
                        )
                    )
        if node.type in CALL_TYPES:
            name = _callee_name(node, source).lower()
            loop_depth = len(_enclosing_loops(node))
            if name in SLOW_CALLS and loop_depth:
                findings.append(
                    _finding(
                        relative,
                        source,
                        node,
                        f"`{name}` is called inside a loop and may repeat I/O for each iteration.",
                        severity=Severity.HIGH,
                        big_o_time="Estimated O(n) calls, plus I/O latency per iteration",
                        big_o_space="O(1) auxiliary",
                        what="Repeated database or network work.",
                        how="Batch the operation or move it outside the loop when semantics "
                        "allow.",
                        confidence="high",
                        assumptions="Assumes each call performs real I/O; the per-call latency "
                        "is not statically known. Estimate, not a proven bound.",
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
                        big_o_time="Estimated O(n)",
                        big_o_space="Estimated O(n) for the growing collection",
                        what="A collection receives one or more entries per loop iteration.",
                        how="Stream results or avoid retaining values that are no longer needed.",
                        confidence="high",
                        assumptions="Assumes entries are retained for the lifetime of the "
                        "collection and not trimmed. Static estimate, not a proven bound.",
                    )
                )
            elif name in SORT_CALLS:
                findings.append(
                    _finding(
                        relative,
                        source,
                        node,
                        "Sorting requires O(n log n) time and may allocate O(n) auxiliary space.",
                        big_o_time="O(n log n) for comparison-based sorts (assumed)",
                        big_o_space="O(n) typical auxiliary space (assumed)",
                        what="Comparison-based sorting of the input collection.",
                        how=(
                            "Avoid sorting if order is unnecessary, or use a bounded "
                            "selection strategy."
                        ),
                        confidence="medium",
                        assumptions="Assumes a comparison-based sort such as Timsort or "
                        "introsort; radix/hashing-based sorts or already-sorted inputs may "
                        "behave differently. The concrete implementation is not verified.",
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
                            "Prove a strict decreasing measure and bounded depth, or use "
                            "iteration."
                        ),
                        confidence="medium",
                        assumptions="The recurrence (branching factor and decreasing measure) "
                        "cannot be determined statically from this call site, so no Big-O "
                        "bound is claimed; the space bound assumes one frame per depth level.",
                    )
                )
                break
    return findings


def _parser(language: str):
    # Ship the core grammars as wheels so an offline VM needs no runtime downloads.
    if language in {"python", "javascript", "typescript", "tsx"}:
        import tree_sitter_javascript
        import tree_sitter_python
        import tree_sitter_typescript
        from tree_sitter import Language, Parser

        grammar = {
            "python": tree_sitter_python.language,
            "javascript": tree_sitter_javascript.language,
            "typescript": tree_sitter_typescript.language_typescript,
            "tsx": tree_sitter_typescript.language_tsx,
        }[language]
        return Parser(Language(grammar()))
    from tree_sitter_language_pack import Pack

    pack = Pack.new()
    if language not in pack.downloaded_languages():
        raise LookupError("grammar not installed")
    return pack.parser(language)


def index_repo(repo: IngestedRepo) -> RepoIndex:
    parsed = 0
    findings: list[Finding] = []
    max_findings = get_settings().max_static_findings
    skipped: list[str] = []
    symbols: dict[str, list[dict[str, object]]] = {}
    parser_cache = {}
    for relative in repo.files:
        path = repo.root / relative
        language = detect_language(path)
        if language is None:
            continue
        if language not in parser_cache:
            try:
                parser_cache[language] = _parser(language)
            except Exception as error:
                skipped.append(f"tree-sitter: {language} unavailable ({type(error).__name__})")
                parser_cache[language] = None
        parser = parser_cache[language]
        if parser is None:
            continue
        try:
            source = path.read_bytes()
            tree = parser.parse(source)
        except Exception as error:
            skipped.append(f"tree-sitter:{relative}:{type(error).__name__}")
            continue
        if tree is None or tree.root_node.has_error:
            skipped.append(f"tree-sitter:syntax error in {relative}")
            continue
        parsed += 1
        nodes = _walk(tree.root_node)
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
    return RepoIndex(findings, skipped, symbols, parsed)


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
    max_lines = get_settings().max_rg_lines
    lines = []
    try:
        with subprocess.Popen(
            command, cwd=repo.root, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace",
        ) as process:
            timer = threading.Timer(10, process.kill)
            timer.start()
            try:
                assert process.stdout is not None
                for line in process.stdout:
                    if len(lines) == max_lines:
                        process.kill()
                        return lines, True
                    lines.append(line.rstrip("\r\n"))
                if process.wait() not in {0, 1}:
                    raise RuntimeError("ripgrep search failed or timed out")
            finally:
                timer.cancel()
    except OSError as error:
        raise RuntimeError("ripgrep is unavailable") from error
    return lines, False
