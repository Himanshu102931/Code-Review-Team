import asyncio
import logging
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from pydantic_graph import GraphBuilder, StepContext

from app import store
from app.agents.models import ModelPlan, make_agent, usage_limits
from app.agents.prompts import QUICK_PROMPT, SYSTEM_PROMPT, wrap_untrusted
from app.agents.router import classify_request
from app.auth import AuthContext
from app.repo.indexer import SEARCH_STOPWORDS, search_repo
from app.repo.loader import EXTENSIONLESS_CONFIG_FILES, IngestedRepo
from app.repo.static_checks import StaticReport, _test_file, run_static_checks
from app.schemas import AskRequest, AskResponse, Finding, ReviewMode, Telemetry

EmitEvent = Callable[[str, dict[str, object]], Awaitable[None]]
HistoryEntry = tuple[str, str]
logger = logging.getLogger("code_review_team")
DECLARATION_FILES = EXTENSIONLESS_CONFIG_FILES | {
    "pyproject.toml",
    "setup.cfg",
    "setup.py",
    "cargo.toml",
    "go.mod",
    "package.json",
    "noxfile.py",
    "tox.ini",
    "docker-compose.yml",
}
_FACTUAL_OPENERS = (
    "which ", "what ", "where ", "how ", "who ", "when ", "why ",
    "is there", "are there", "does ", "do ", "can ", "list ",
    "explain ", "describe ", "tell me ", "show me ",
)
_REVIEW_SIGNALS = (
    "review", "audit", "vulnerabilit", "security issue", "security risk",
    "security problem", "security flaw", "risk", "weakness", "exploit",
    "insecure", "find ", "identify ", "hunt ", "look for", "check for",
    "assess", "scan", "flag ", "detect ", "recommend", "suggest", "fix ",
    "improve", "attack", "bypass",
)


def _factual_question(query: str) -> bool:
    """Distinguish questions about implemented behavior from review/audit requests."""
    lowered = " ".join(query.lower().split())
    if any(signal in lowered for signal in _REVIEW_SIGNALS):
        return False
    return "?" in lowered or lowered.startswith(_FACTUAL_OPENERS)


_EXPLICIT_CODE_SIGNALS = (
    "review", "audit", "bug", "security", "vulnerab", "risk", "exploit",
    "insecure", "complexity", "big-o", "big o", "performance", "full report",
    "scan", "check the code", "search the code", "in-depth", "in depth",
    "finding", "find ", "identify ", "detect ", "fix ", "improve", "refactor",
    "lint", "error", "issue", "citation", "evidence", "scanner",
)
_QUICK_README_CHARS = 6_000


def _needs_code_evidence(query: str, mode: ReviewMode | None) -> bool:
    lowered = " ".join(query.lower().split())
    if mode is not None and mode not in {ReviewMode.SUMMARY, ReviewMode.QA}:
        return True
    return any(signal in lowered for signal in _EXPLICIT_CODE_SIGNALS)


class Dismissal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule: str = ""
    file: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    evidence_snippet: str
    reason: str


class AnalysisResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answer: str
    findings: list[Finding]
    dismissed: list[Dismissal] = Field(default_factory=list)


@dataclass
class ReviewInput:
    repo: IngestedRepo
    request: AskRequest
    auth: AuthContext
    started_at: float
    cache_hit: bool
    emit: EmitEvent
    history: list[HistoryEntry] = field(default_factory=list)
    session_updated_at: int | None = None


def _result_usage(result: object) -> tuple[int, int | None, int | None]:
    """Return (requests, tokens_in, tokens_out); tokens are None when not measured."""
    usage_value = getattr(result, "usage", None)
    usage = usage_value() if callable(usage_value) else usage_value
    if usage is None:
        return 1, None, None
    return (
        int(getattr(usage, "requests", 1)),
        int(getattr(usage, "input_tokens", 0)),
        int(getattr(usage, "output_tokens", 0)),
    )


def _result_model_names(result: object) -> list[str]:
    messages = getattr(result, "new_messages", None)
    messages = messages() if callable(messages) else []
    return list(
        dict.fromkeys(
            model_id
            for message in messages
            if isinstance(model_id := getattr(message, "model_id", None), str) and model_id
        )
    )


def _merge_total(current: int | None, value: int | None) -> int | None:
    if current is None or value is None:
        return None
    return current + value


def _redact_rg_lines(lines: list[str], report: StaticReport, repo: IngestedRepo) -> list[str]:
    redacted: list[str] = []
    for line in lines:
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[1].isdigit():
            path, line_number, content = parts
            try:
                candidate = Path(path)
                if not candidate.is_absolute():
                    candidate = repo.root / candidate
                relative = str(candidate.resolve().relative_to(repo.root.resolve())).replace(
                    "\\", "/"
                )
                line = f"{relative}:{line_number}:" + report.redactor.redact_file(
                    content, relative, int(line_number)
                )
            except ValueError:
                line = report.redactor.redact(line)
        else:
            line = report.redactor.redact(line)
        redacted.append(line)
    return redacted


def _later_declarations(
    text: str, relative: str, terms: set[str], head_chars: int, report: StaticReport
) -> str:
    """Return bounded, redacted windows around query matches beyond the head excerpt."""
    lines = text.splitlines()
    head_lines = len(text[:head_chars].splitlines())
    windows = []
    for index in range(head_lines, len(lines)):
        if not any(term in lines[index].lower() for term in terms):
            continue
        start = max(head_lines, index - 2)
        end = min(len(lines), index + 3)
        chunk = report.redactor.redact_file("\n".join(lines[start:end]), relative, start + 1)
        windows.append(f"{relative}:{start + 1}-{end}\n{chunk}")
        if len(windows) >= 3:
            break
    return "\n\n".join(windows)


def _line_relevance(line: str, terms: set[str]) -> int:
    lowered = line.lower()
    declaration = (
        3 * ("@" in line and '"/' in line)
        + 2 * ("Depends(" in line)
        + ("def " in line or "class " in line or "raise " in line)
    )
    return sum(term in lowered for term in terms) + declaration


_QUERY_WINDOW_MAX_BYTES = 10_000_000
_QUERY_WINDOW_FILE_BYTES = 40_000


def _query_windows(
    repo: IngestedRepo,
    report: StaticReport,
    terms: set[str],
    exclude: set[str],
    budget: int = 4200,
    per_file: int = 700,
) -> str:
    """Return bounded, redacted windows around query-relevant code in scanned files."""
    root = repo.root.resolve()
    contents: dict[str, str] = {}
    scored: list[tuple[int, int, str]] = []
    scanned_bytes = 0
    for relative in repo.files:
        if relative in exclude or scanned_bytes >= _QUERY_WINDOW_MAX_BYTES:
            continue
        path = (repo.root / relative).resolve()
        if not path.is_relative_to(root):
            continue
        with path.open("rb") as source:
            raw = source.read(
                min(
                    _QUERY_WINDOW_FILE_BYTES,
                    _QUERY_WINDOW_MAX_BYTES - scanned_bytes,
                )
            )
        scanned_bytes += len(raw)
        text = raw.decode("utf-8", errors="replace")
        contents[relative] = text
        lowered = text.lower()
        distinct = sum(term in lowered for term in terms)
        if not distinct:
            continue
        total = sum(term in line for line in lowered.splitlines() for term in terms)
        scored.append((distinct, total, relative))
    scored.sort(key=lambda item: (-item[0], -item[1], len(item[2]), item[2]))
    sections: list[str] = []
    used = 0
    for _, _, relative in scored[:8]:
        lines = contents[relative].splitlines()
        ranked = sorted(
            (-_line_relevance(line, terms), index) for index, line in enumerate(lines)
        )
        chosen: list[tuple[int, int]] = []
        chunks: list[str] = []
        section_len = 0
        for score, index in ranked:
            if score == 0 or len(chosen) >= 3:
                break
            start = max(0, index - 2)
            end = min(len(lines), index + 4)
            if any(start < prev_end and end > prev_start for prev_start, prev_end in chosen):
                continue
            chunk = f"{relative}:{start + 1}-{end}\n" + report.redactor.redact_file(
                "\n".join(lines[start:end]), relative, start + 1
            )
            candidate_len = section_len + (2 if chunks else 0) + len(chunk)
            output_len = used + (2 if sections else 0) + candidate_len
            if candidate_len > per_file or output_len > budget:
                continue
            chosen.append((start, end))
            chunks.append(chunk)
            section_len = candidate_len
        if not chunks:
            continue
        section = "\n\n".join(chunks)
        sections.append(section)
        used += (2 if len(sections) > 1 else 0) + len(section)
        if used >= budget:
            break
    return "\n\n".join(sections)


def _summary_context(repo: IngestedRepo, report: StaticReport, query: str) -> str:
    lowered_query = query.lower().replace("\\", "/")
    exact_files = [
        relative
        for relative in repo.files
        if relative.lower() in lowered_query or Path(relative).name.lower() in lowered_query
    ]
    # Give overview requests real source evidence even when no file is named.
    readmes = [p for p in repo.files if Path(p).name.lower() in {"readme.md", "readme.rst"}]
    readmes.sort(key=lambda p: p.count("/"))
    named = [
        path for path, entries in report.symbols.items()
        if path in repo.files and any(str(e["name"]).lower() in lowered_query for e in entries)
    ]
    entrypoints = [
        p for p in repo.files
        if Path(p).name.lower() in {"main.py", "app.py", "app.tsx", "main.tsx", "package.json"}
    ]
    if not repo.files:
        raise ValueError("No indexed files are available for this question.")
    terms = set(re.findall(r"[a-z]{3,}", lowered_query)) - SEARCH_STOPWORDS
    matching = [
        path for path in repo.files
        if any(part in term or term in part for term in terms
               for part in re.findall(r"[a-z]{3,}", Path(path).stem.lower()))
    ]
    matching.sort(key=lambda path: ("test" in path.lower(), len(path)))
    declarations = [p for p in repo.files if Path(p).name.lower() in DECLARATION_FILES]
    declarations.sort(
        key=lambda p: (
            not any(term in p.lower() for term in terms),
            Path(p).name.lower() not in {"pyproject.toml", "caddyfile", "package.json",
                                         "docker-compose.yml", "noxfile.py"},
            len(p),
        )
    )
    priority = list(dict.fromkeys(exact_files + matching + named + entrypoints))
    # Reserve room for authoritative configuration declarations alongside query-relevant code.
    sources = list(dict.fromkeys(priority[:2] + declarations[:2] + priority[2:]
                                 + list(report.symbols) + list(repo.files)))[:4]
    matched = set(exact_files + matching + named) | set(declarations)
    selected_files = list(dict.fromkeys(sources + readmes[:2] + list(repo.files[:100])))[:100]
    descriptions = "\n".join(f"- {path}" for path in selected_files)
    symbols = "\n".join(
        f"{relative}: "
        + ", ".join(f"{item['kind']} {item['name']}@{item['line']}" for item in entries[:30])
        for relative, entries in list(report.symbols.items())[:100]
        if relative in selected_files
    )
    excerpts = []
    for relative in dict.fromkeys(readmes[:1] + sources):
        if relative not in repo.files:
            continue
        path = (repo.root / relative).resolve()
        if not path.is_relative_to(repo.root.resolve()):
            continue
        cap = 4000 if relative in readmes or relative in exact_files else (
            7000 if relative in matched else 1500
        )
        with path.open(encoding="utf-8", errors="replace") as source:
            text = source.read(40000)
        excerpt = report.redactor.redact_file(text[:cap], relative, 1)
        if cap < len(text) and relative not in readmes:
            later = _later_declarations(text, relative, terms, cap, report)
            if later:
                excerpt += "\n\nDecisive declarations later in file:\n" + later[:2400]
        excerpts.append(f"{relative}:\n{excerpt}")
    window_terms = terms | {
        term[:-1] for term in terms if len(term) > 4 and term.endswith("s")
    }
    windows = _query_windows(repo, report, window_terms, set(readmes[:1]))
    window_section = f"\n\nQuery-relevant source windows:\n{windows}" if windows else ""
    base = (
        f"Repository file inventory:\n{descriptions[:1800]}\n\n"
        f"Source excerpts:\n" + "\n\n".join(excerpts)
        + f"\n\nTree-sitter symbol map:\n{symbols[:1800]}"
    )
    return (base[: 14000 - len(window_section)] + window_section)[:14000]


def _relevant_findings(
    findings: list[Finding], query: str, repo: IngestedRepo, report: StaticReport
) -> list[Finding]:
    lowered_query = query.lower().replace("\\", "/")
    exact_files = [
        relative
        for relative in repo.files
        if relative.lower() in lowered_query or Path(relative).name.lower() in lowered_query
    ]
    candidates = [finding for finding in findings if not exact_files or finding.file in exact_files]
    path_terms = {
        term.lower()
        for relative in exact_files
        for term in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", Path(relative).stem)
    }
    terms = {
        term.lower()
        for term in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", query)
        if term.lower() not in SEARCH_STOPWORDS
    } - path_terms - {"issue", "issues", "risks", "vulnerability", "vulnerabilities"}
    if len(candidates) > 40:
        candidates = candidates[:40]
    if not terms:
        return candidates
    relevant: list[Finding] = []
    for finding in candidates:
        symbols = report.symbols.get(finding.file, [])
        enclosing = [
            str(item["name"])
            for item in symbols
            if item["kind"] in {"function_definition", "function_declaration", "function_item"}
            and item["line"] <= finding.line_start
        ]
        context = " ".join(
            [finding.file, finding.explanation, finding.evidence_snippet, *enclosing]
        ).lower()
        if any(term in context for term in terms):
            relevant.append(finding)
    return relevant


def _complexity_context(repo: IngestedRepo, report: StaticReport, findings: list[Finding]) -> str:
    sections: list[str] = []
    source_by_file: dict[str, list[str]] = {}
    target_symbols: set[str] = set()
    for finding in findings:
        if finding.category != "complexity":
            continue
        source = source_by_file.setdefault(
            finding.file,
            (repo.root / finding.file).read_text(encoding="utf-8", errors="replace").splitlines(),
        )
        start = max(1, finding.line_start - 8)
        end = min(len(source), finding.line_end + 8)
        slice_text = "\n".join(
            f"{number}: {source[number - 1]}" for number in range(start, end + 1)
        )
        sections.append(
            f"{finding.file}:{finding.line_start}-{finding.line_end}\n"
            f"{finding.evidence_snippet}\n"
            f"Related slice ({start}-{end}):\n"
            + report.redactor.redact_file(slice_text, finding.file, start)
        )
        header_lines = source[: finding.line_start]
        declaration = next(
            (
                line
                for line in reversed(header_lines[-30:])
                if re.search(r"\b(?:def|fn|function|func)\s+([A-Za-z_]\w*)", line)
            ),
            "",
        )
        match = re.search(r"\b(?:def|fn|function|func)\s+([A-Za-z_]\w*)", declaration)
        if match:
            target_symbols.add(match.group(1))
    caller_matches = {symbol: [] for symbol in target_symbols}
    patterns = {symbol: re.compile(rf"\b{re.escape(symbol)}\s*\(") for symbol in target_symbols}
    for relative in repo.files:
        if not caller_matches:
            break
        source = source_by_file.get(relative)
        if source is None:
            source = (
                (repo.root / relative).read_text(encoding="utf-8", errors="replace").splitlines()
            )
        for number, line in enumerate(source, start=1):
            for symbol, pattern in patterns.items():
                declaration_pattern = re.compile(
                    rf"\b(?:def|fn|function|func)\s+{re.escape(symbol)}\b"
                )
                if (
                    len(caller_matches[symbol]) < 4
                    and pattern.search(line)
                    and not declaration_pattern.search(line)
                ):
                    safe_line = report.redactor.redact_file(line, relative, number)
                    caller_matches[symbol].append(f"{relative}:{number}: {safe_line[:300]}")
        if all(len(lines) >= 4 for lines in caller_matches.values()):
            break
    for symbol, callers in caller_matches.items():
        if callers:
            sections.append(f"Possible callers of {symbol}:\n" + "\n".join(callers))
    return "\n\n".join(sections)[:30000]


def _security_candidate(finding: Finding, include_tests: bool = False) -> bool:
    if not include_tests and _test_file(finding.file):
        return finding.category == "secret" and not finding.rule.startswith("gitleaks:generic-")
    return finding.category in {"security", "secret"}


def _analysis_context(
    repo: IngestedRepo,
    report: StaticReport,
    mode: ReviewMode,
    query: str,
    include_tests: bool = False,
) -> str:
    if mode == ReviewMode.SECURITY and not include_tests:
        repo = replace(repo, files=tuple(p for p in repo.files if not _test_file(p)))
        production = set(repo.files)
        report = replace(
            report, symbols={p: v for p, v in report.symbols.items() if p in production}
        )
        if not repo.files:
            candidates = [f.model_dump_json() for f in report.findings if _security_candidate(f)]
            return "\n".join(candidates) or (
                "No production source files or detected secrets to assess."
            )
    baseline = _summary_context(repo, report, query)
    if mode == ReviewMode.SUMMARY:
        return baseline
    if mode == ReviewMode.COMPLEXITY:
        findings = _relevant_findings(
            [finding for finding in report.findings if finding.category == "complexity"],
            query,
            repo,
            report,
        )
        return (baseline + "\n\n" + _complexity_context(repo, report, findings))[:30000]
    if mode == ReviewMode.SECURITY:
        selected = [f for f in report.findings if _security_candidate(f, include_tests)]
        selected.extend(f for f in report.findings if f.category == "note"
                        and (include_tests or not _test_file(f.file)))
    elif mode == ReviewMode.BUGS:
        selected = [finding for finding in report.findings if finding.category == "bug"]
    elif mode == ReviewMode.FULL_REVIEW:
        selected = report.findings[:40]
    else:
        selected = report.findings
    selected = _relevant_findings(selected, query, repo, report)

    try:
        search_lines, truncated = search_repo(repo, query)
    except RuntimeError as error:
        report.scanners_skipped.append(str(error))
        search_lines, truncated = [], False
    safe_lines = _redact_rg_lines(search_lines, report, repo)
    pieces = [baseline, *(f"Static findings:\n{f.model_dump_json()}" for f in selected[:40])]
    if mode == ReviewMode.SECURITY:
        safe_lines = [line for line in safe_lines if line.split(":", 1)[0] in repo.files]
    if safe_lines:
        pieces.append("Bounded query matches:\n" + "\n".join(safe_lines))
    if truncated:
        pieces.append("Search results were truncated by the configured line cap.")
    return "\n\n".join(pieces)[:30000]


def _validated_citation(
    repo: IngestedRepo,
    report: StaticReport,
    file: str,
    line_start: int,
    line_end: int,
    evidence_snippet: str,
) -> str | None:
    if file not in repo.files or line_start < 1:
        return None
    root = repo.root.resolve()
    path = (repo.root / file).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return None
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if line_end < line_start or line_end > len(lines):
        return None
    claim = evidence_snippet.strip()
    if not claim:
        return None
    # Accept the cited lines with one exact context line on either side, as supplied
    # to the specialist, but only when the match covers the cited line range.
    first = max(0, line_start - 2)
    last = min(len(lines), line_end + 1)
    window = report.redactor.redact_file(
        "\n".join(lines[first:last]), file, first + 1
    )
    redacted_claim = report.redactor.redact(claim)
    cited_start = line_start - 1 - first
    cited_end = line_end - 1 - first
    start = 0
    while (index := window.find(redacted_claim, start)) >= 0:
        end = index + len(redacted_claim) - 1
        if (
            window.count("\n", 0, index) <= cited_start
            and window.count("\n", 0, end) >= cited_end
        ):
            return report.redactor.redact_file(
                "\n".join(lines[line_start - 1 : line_end]), file, line_start
            )[:2000]
        start = index + 1
    return None


def _supported_findings(
    repo: IngestedRepo,
    report: StaticReport,
    findings: list[Finding],
    mode: ReviewMode,
) -> list[Finding]:
    accepted: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()
    for finding in findings:
        exact = _validated_citation(
            repo,
            report,
            finding.file,
            finding.line_start,
            finding.line_end,
            finding.evidence_snippet,
        )
        if exact is None:
            continue
        if finding.category == "complexity" and not all(
            (finding.big_o_time, finding.big_o_space, finding.what, finding.where, finding.how)
        ):
            continue
        key = (finding.file, finding.line_start, finding.rule or finding.category)
        if key in seen:
            continue
        seen.add(key)
        accepted.append(
            finding.model_copy(
                update={
                    "evidence_snippet": exact,
                    "where": finding.where or f"{finding.file}:{finding.line_start}",
                }
            )
        )
    return accepted


def _security_warnings(report: StaticReport, include_tests: bool) -> list[Finding]:
    warnings: dict[tuple[str, int, str], Finding] = {}
    for finding in report.findings:
        if _security_candidate(finding, include_tests):
            warnings.setdefault((finding.file, finding.line_start, finding.rule), finding)
    return list(warnings.values())


def _normalize_rule(rule: str) -> str:
    return rule.strip().lower().removeprefix("bandit ")


def _accounted_warning(
    item: Finding | Dismissal,
    warnings: list[Finding],
) -> Finding | None:
    candidates = [
        warning
        for warning in warnings
        if item.file == warning.file
        and item.line_end >= warning.line_start
        and warning.line_end >= item.line_start
    ]
    if not candidates:
        return None
    rule = _normalize_rule(item.rule)
    if not rule:
        return candidates[0] if len(candidates) == 1 else None
    explicit = [
        warning
        for warning in candidates
        if _normalize_rule(warning.rule) == rule
    ]
    if not explicit:
        return None
    exact_line = [
        warning for warning in explicit if warning.line_start == item.line_start
    ]
    return min(
        exact_line or explicit,
        key=lambda warning: (warning.file, warning.line_start, warning.rule),
    )


def _security_answer(
    report: StaticReport,
    confirmed: list[Finding],
    dismissed: list[tuple[Finding, str]],
    unresolved: list[Finding],
) -> str:
    sections: list[str] = []
    if confirmed:
        lines = ["Confirmed risks:"]
        for finding in confirmed:
            label = f"`{finding.file}:{finding.line_start}`"
            if finding.rule:
                label += f" ({finding.rule})"
            lines.append(f"- {label}: {report.redactor.redact(finding.explanation)}")
        sections.append("\n".join(lines))
    else:
        sections.append("No confirmed security risks were identified.")
    if dismissed:
        lines = ["Dismissed scanner warnings:"]
        for warning, reason in dismissed:
            lines.append(
                f"- `{warning.file}:{warning.line_start}` ({warning.rule}): "
                f"{report.redactor.redact(reason)}"
            )
        sections.append("\n".join(lines))
    if unresolved:
        lines = ["Unresolved scanner warnings:"]
        for warning in unresolved:
            lines.append(
                f"- `{warning.file}:{warning.line_start}` "
                f"({warning.rule}, {warning.severity.value}): "
                f"{report.redactor.redact(warning.explanation)}"
            )
        sections.append("\n".join(lines))
    skipped = list(dict.fromkeys(report.scanners_skipped))
    if skipped:
        sections.append(
            "Skipped checks:\n"
            + "\n".join(f"- {report.redactor.redact(item)}" for item in skipped)
        )
    return "\n\n".join(sections)


async def _run_specialist(
    repo: IngestedRepo,
    report: StaticReport,
    auth: AuthContext,
    mode: ReviewMode,
    query: str,
    role: str,
    instructions: str,
    emit: EmitEvent,
    history: list[HistoryEntry] | None = None,
    include_tests: bool = False,
) -> tuple[AnalysisResult, ModelPlan, object]:
    await emit("step", {"name": f"{role}_analysis"})
    agent, plan = make_agent(AnalysisResult, auth, role, f"{SYSTEM_PROMPT}\n{instructions}")
    context = _analysis_context(repo, report, mode, query, include_tests)
    history_text = "\n".join(f"{entry_role}: {content}" for entry_role, content in history or [])
    prompt = (
        f"Conversation history (earlier turns, bounded):\n"
        f"{wrap_untrusted('conversation history', history_text or '(no earlier turns)')}\n"
        f"User request:\n{wrap_untrusted('user request', query)}\n"
        f"Evidence:\n{wrap_untrusted('repository evidence', context)}"
    )
    await emit("metric", {"llm_call": 1})
    try:
        result = await agent.run(report.redactor.redact(prompt), usage_limits=usage_limits())
    finally:
        await plan.close()
    return result.output, plan, result


def _quick_context(repo: IngestedRepo, report: StaticReport) -> str:
    """Bounded, redacted README evidence plus file names; no source code analysis."""
    readmes = sorted(
        (p for p in repo.files if Path(p).name.lower().startswith("readme")),
        key=lambda path: (path.count("/"), len(path), path),
    )
    root = repo.root.resolve()
    sections: list[str] = []
    if readmes:
        relative = readmes[0]
        path = (repo.root / relative).resolve()
        if path.is_relative_to(root) and path.is_file():
            with path.open("rb") as source:
                raw = source.read(40_000)
            text = raw.decode("utf-8", errors="replace")
            excerpt = report.redactor.redact_file(text[:_QUICK_README_CHARS], relative, 1)
            sections.append(f"{relative}:\n{excerpt}")
    else:
        sections.append("No README documentation was found in this repository.")
    inventory = "\n".join(f"- {name}" for name in repo.files[:100])
    sections.append(f"Repository file names:\n{inventory[:2000]}")
    return "\n\n".join(sections)


def _persist_exchange(
    input_data: ReviewInput,
    query: str,
    answer: str,
    findings: list[Finding],
    answer_source: Literal["readme", "code"] = "code",
) -> str:
    session_id = input_data.request.session_id
    try:
        if session_id is None:
            session_id = store.create_session(
                input_data.auth.key_id,
                input_data.repo.repo_id,
                query[:80],
            )
        store.append_exchange(
            session_id, input_data.auth.key_id, query, answer, findings,
            answer_source=answer_source, question=query,
        )
    except store.SessionExpiredError:
        raise
    except FileNotFoundError:
        if (
            input_data.request.session_id
            and input_data.session_updated_at is not None
            and store.is_session_expired(input_data.session_updated_at)
        ):
            raise store.SessionExpiredError("Session expired") from None
        session_id = store.create_session(
            input_data.auth.key_id,
            input_data.repo.repo_id,
            query[:80],
        )
        store.append_exchange(
            session_id, input_data.auth.key_id, query, answer, findings,
            answer_source=answer_source, question=query,
        )
    return session_id


async def _quick_readme_answer(
    input_data: ReviewInput,
    report: StaticReport,
    query: str,
    scan_ms: int,
) -> AskResponse:
    """One fast model call over bounded, redacted README evidence; no router or code scan."""
    started = time.perf_counter()
    await input_data.emit("step", {"name": "quick_readme"})
    agent, plan = make_agent(str, input_data.auth, "quick", QUICK_PROMPT)
    context = _quick_context(input_data.repo, report)
    prompt = (
        f"User request:\n{wrap_untrusted('user request', query)}\n"
        f"Documentation:\n{wrap_untrusted('repository documentation', context)}"
    )
    await input_data.emit("metric", {"llm_call": 1})
    try:
        result = await agent.run(
            report.redactor.redact(prompt), usage_limits=usage_limits()
        )
    finally:
        await plan.close()
    model_ms = int((time.perf_counter() - started) * 1000)
    answer = report.redactor.redact(str(result.output).strip())
    calls, tokens_in, tokens_out = _result_usage(result)
    session_id = _persist_exchange(
        input_data, query, answer, [], answer_source="readme"
    )
    logger.info(
        "review timing: depth=quick mode=summary scan_ms=%s model_ms=%s calls=%s",
        scan_ms,
        model_ms,
        calls,
    )
    return AskResponse(
        mode=ReviewMode.SUMMARY,
        answer=answer,
        findings=[],
        telemetry=Telemetry(
            latency_ms=int((time.perf_counter() - input_data.started_at) * 1000),
            llm_calls=calls,
            cache_hit=input_data.cache_hit or report.cache_hit,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            model_used=_result_model_names(result),
            filters_applied=list(input_data.repo.filters_applied),
            scanners_ran=report.scanners_ran,
            scanners_skipped=report.scanners_skipped,
        ),
        session_id=session_id,
        answer_source="readme",
    )


async def _review(input_data: ReviewInput) -> AskResponse:
    scan_started = time.perf_counter()
    await input_data.emit("step", {"name": "static_scan"})
    report = await asyncio.to_thread(run_static_checks, input_data.repo)
    if "gitleaks" not in report.scanners_ran:
        raise ValueError("AI review requires a successful Gitleaks scan. Check skipped checks.")
    query = report.redactor.redact(input_data.request.query)
    scan_ms = int((time.perf_counter() - scan_started) * 1000)
    if input_data.request.depth == "quick" and not _needs_code_evidence(
        query, input_data.request.mode
    ):
        return await _quick_readme_answer(input_data, report, query, scan_ms)
    routing_started = time.perf_counter()
    await input_data.emit("step", {"name": "routing"})
    model_used: list[str] = []
    if input_data.request.mode is not None:
        # An explicit mode skips the router: one focused specialist call.
        mode = input_data.request.mode
        calls, tokens_in, tokens_out = 0, 0, 0
    else:
        mode, _router_plan, router_result = await classify_request(
            query, input_data.auth, input_data.emit
        )
        # Security review replaces the answer with a scanner report, so a factual
        # question misclassified by the router must stay on the direct-answer path.
        if mode == ReviewMode.SECURITY and _factual_question(query):
            mode = ReviewMode.SUMMARY
        calls, tokens_in, tokens_out = _result_usage(router_result)
        model_used.extend(_result_model_names(router_result))
    routing_ms = int((time.perf_counter() - routing_started) * 1000)
    model_started = time.perf_counter()
    outputs: list[AnalysisResult] = []

    if mode == ReviewMode.FULL_REVIEW:
        tasks = [
            asyncio.create_task(
                _run_specialist(
                    input_data.repo,
                    report,
                    input_data.auth,
                    ReviewMode.FULL_REVIEW,
                    query,
                    "analysis",
                    (
                        "Review only concrete bugs and security vulnerabilities; "
                        "do not report unrelated issues."
                    ),
                    input_data.emit,
                    input_data.history,
                )
            ),
            asyncio.create_task(
                _run_specialist(
                    input_data.repo,
                    report,
                    input_data.auth,
                    ReviewMode.COMPLEXITY,
                    query,
                    "complexity",
                    "Analyze only statically flagged complexity slices and their callers.",
                    input_data.emit,
                    input_data.history,
                )
            ),
        ]
        try:
            specialized = await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        for output, _plan, result in specialized:
            outputs.append(output)
            model_used.extend(_result_model_names(result))
            used, run_tokens_in, run_tokens_out = _result_usage(result)
            calls += used
            tokens_in = _merge_total(tokens_in, run_tokens_in)
            tokens_out = _merge_total(tokens_out, run_tokens_out)
    else:
        output, _plan, result = await _run_specialist(
            input_data.repo,
            report,
            input_data.auth,
            mode,
            query,
            "complexity" if mode == ReviewMode.COMPLEXITY else "analysis",
            (
                "Evaluate each warning against the code. Return a finding only when its exact "
                "snippet and surrounding code establish a concrete security impact. Explain "
                "the input, operation and impact. Use category security or secret. "
                "Imports, assertions and fixed commands alone do not confirm a risk. "
                "If the code shows a warning is safe, return a dismissed entry with file, "
                "line_start, line_end, rule, an exact evidence_snippet from the supplied "
                "code, and a concrete source-supported reason. Never claim that the code "
                "is secure."
                if mode == ReviewMode.SECURITY else "Address the latest question directly."
            ),
            input_data.emit,
            input_data.history,
            include_tests=input_data.request.include_tests,
        )
        outputs.append(output)
        model_used.extend(_result_model_names(result))
        used, run_tokens_in, run_tokens_out = _result_usage(result)
        calls += used
        tokens_in = _merge_total(tokens_in, run_tokens_in)
        tokens_out = _merge_total(tokens_out, run_tokens_out)

    raw_findings = [finding for output in outputs for finding in output.findings]
    findings = _supported_findings(input_data.repo, report, raw_findings, mode)
    deterministic_categories = {
        ReviewMode.FULL_REVIEW: {"complexity", "secret", "security"},
        ReviewMode.COMPLEXITY: {"complexity"},
    }.get(mode, set())
    deterministic = _relevant_findings(
        [
            finding
            for finding in report.findings
            if finding.category in deterministic_categories
            and (
                finding.category != "complexity"
                or all(
                    (
                        finding.big_o_time,
                        finding.big_o_space,
                        finding.what,
                        finding.where,
                        finding.how,
                    )
                )
            )
        ],
        query,
        input_data.repo,
        report,
    )
    existing = {(item.file, item.line_start, item.line_end) for item in findings}
    findings.extend(
        finding
        for finding in deterministic
        if (finding.file, finding.line_start, finding.line_end) not in existing
    )
    answer = report.redactor.redact(
        "\n\n".join(output.answer.strip() for output in outputs if output.answer.strip())
    )
    if mode == ReviewMode.SECURITY:
        secrets = {(f.file, f.line_start) for f in report.findings
                   if f.category == "secret" and _security_candidate(f)}
        findings = [f for f in findings if _security_candidate(f, input_data.request.include_tests)
                    and (input_data.request.include_tests or not _test_file(f.file)
                         or (f.file, f.line_start) in secrets)
                    and f.explanation.strip()]
        warnings = _security_warnings(report, input_data.request.include_tests)
        confirmed_warning_keys: set[tuple[str, int, str]] = set()
        for finding in findings:
            warning = _accounted_warning(finding, warnings)
            if warning is not None:
                confirmed_warning_keys.add(
                    (warning.file, warning.line_start, warning.rule)
                )
        dismissed: list[tuple[Finding, str]] = []
        dismissed_warning_keys: set[tuple[str, int, str]] = set()
        for item in (dismissal for output in outputs for dismissal in output.dismissed):
            reason = item.reason.strip()
            if not reason:
                continue
            if _validated_citation(
                input_data.repo,
                report,
                item.file,
                item.line_start,
                item.line_end,
                item.evidence_snippet,
            ) is None:
                continue
            warning = _accounted_warning(item, warnings)
            if warning is None:
                continue
            key = (warning.file, warning.line_start, warning.rule)
            if key in confirmed_warning_keys or key in dismissed_warning_keys:
                continue
            dismissed.append((warning, reason))
            dismissed_warning_keys.add(key)
        unresolved = [
            warning
            for warning in warnings
            if (warning.file, warning.line_start, warning.rule)
            not in confirmed_warning_keys | dismissed_warning_keys
        ]
        answer = _security_answer(report, findings, dismissed, unresolved)
    model_ms = int((time.perf_counter() - model_started) * 1000)
    logger.info(
        "review timing: depth=in_depth mode=%s scan_ms=%s routing_ms=%s model_ms=%s calls=%s",
        mode.value,
        scan_ms,
        routing_ms,
        model_ms,
        calls,
    )
    # Persist the exchange: explicit session, or create one so the caller can follow up.
    session_id = _persist_exchange(input_data, query, answer, findings)
    telemetry = Telemetry(
        latency_ms=int((time.perf_counter() - input_data.started_at) * 1000),
        llm_calls=calls,
        cache_hit=input_data.cache_hit or report.cache_hit,
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        model_used=list(dict.fromkeys(model_used)),
        filters_applied=list(input_data.repo.filters_applied),
        scanners_ran=report.scanners_ran,
        scanners_skipped=report.scanners_skipped,
    )
    return AskResponse(
        mode=mode,
        answer=answer,
        findings=findings,
        telemetry=telemetry,
        session_id=session_id,
        answer_source="code",
    )


_graph = GraphBuilder(input_type=ReviewInput, output_type=AskResponse)


@_graph.step
async def review_step(ctx: StepContext[None, None, ReviewInput]) -> AskResponse:
    return await _review(ctx.inputs)


_graph.add(
    _graph.edge_from(_graph.start_node).to(review_step),
    _graph.edge_from(review_step).to(_graph.end_node),
)
REVIEW_GRAPH = _graph.build()
