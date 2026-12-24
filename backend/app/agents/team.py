import asyncio
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, ConfigDict
from pydantic_graph import GraphBuilder, StepContext

from app import store
from app.agents.models import ModelPlan, make_agent, usage_limits
from app.agents.prompts import SYSTEM_PROMPT, wrap_untrusted
from app.agents.router import classify_request
from app.auth import AuthContext
from app.repo.indexer import SEARCH_STOPWORDS, search_repo
from app.repo.loader import IngestedRepo
from app.repo.static_checks import StaticReport, run_static_checks
from app.schemas import AskRequest, AskResponse, Finding, ReviewMode, Telemetry

EmitEvent = Callable[[str, dict[str, object]], Awaitable[None]]
HistoryEntry = tuple[str, str]


class AnalysisResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answer: str
    findings: list[Finding]


@dataclass
class ReviewInput:
    repo: IngestedRepo
    request: AskRequest
    auth: AuthContext
    started_at: float
    cache_hit: bool
    emit: EmitEvent
    history: list[HistoryEntry] = field(default_factory=list)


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
    sources = list(dict.fromkeys(exact_files + matching + named + entrypoints
                                + list(report.symbols) + list(repo.files)))[:4]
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
        with path.open(encoding="utf-8", errors="replace") as source:
            excerpt = source.read(4000 if relative in readmes or relative in exact_files else 1500)
        excerpts.append(f"{relative}:\n{report.redactor.redact_file(excerpt, relative, 1)}")
    return (
        f"Repository file inventory:\n{descriptions[:1800]}\n\n"
        f"Source excerpts:\n" + "\n\n".join(excerpts)
        + f"\n\nTree-sitter symbol map:\n{symbols[:1800]}"
    )[:14000]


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


def _analysis_context(
    repo: IngestedRepo,
    report: StaticReport,
    mode: ReviewMode,
    query: str,
) -> str:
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
        selected = [
            finding for finding in report.findings if finding.category in {"security", "secret"}
        ]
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
    if safe_lines:
        pieces.append("Bounded query matches:\n" + "\n".join(safe_lines))
    if truncated:
        pieces.append("Search results were truncated by the configured line cap.")
    return "\n\n".join(pieces)[:30000]


def _supported_findings(
    repo: IngestedRepo,
    report: StaticReport,
    findings: list[Finding],
    mode: ReviewMode,
) -> list[Finding]:
    accepted: list[Finding] = []
    seen: set[tuple[str, int, int, str]] = set()
    for finding in findings:
        if finding.file not in repo.files or finding.line_start < 1:
            continue
        path = repo.root / finding.file
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        if finding.line_end < finding.line_start or finding.line_end > len(lines):
            continue
        exact = report.redactor.redact_file(
            "\n".join(lines[finding.line_start - 1 : finding.line_end]),
            finding.file,
            finding.line_start,
        )
        claim = finding.evidence_snippet.strip()
        if not claim or report.redactor.redact(claim) not in exact:
            continue
        if finding.category == "complexity" and not all(
            (finding.big_o_time, finding.big_o_space, finding.what, finding.where, finding.how)
        ):
            continue
        key = (finding.file, finding.line_start, finding.line_end, finding.explanation)
        if key in seen:
            continue
        seen.add(key)
        accepted.append(
            finding.model_copy(
                update={
                    "evidence_snippet": exact[:2000],
                    "where": finding.where or f"{finding.file}:{finding.line_start}",
                }
            )
        )
    return accepted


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
) -> tuple[AnalysisResult, ModelPlan, object]:
    await emit("step", {"name": f"{role}_analysis"})
    agent, plan = make_agent(AnalysisResult, auth, role, f"{SYSTEM_PROMPT}\n{instructions}")
    context = _analysis_context(repo, report, mode, query)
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


async def _review(input_data: ReviewInput) -> AskResponse:
    await input_data.emit("step", {"name": "static_scan"})
    report = await asyncio.to_thread(run_static_checks, input_data.repo)
    if "gitleaks" not in report.scanners_ran:
        raise ValueError("AI review requires a successful Gitleaks scan. Check skipped checks.")
    query = report.redactor.redact(input_data.request.query)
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
        calls, tokens_in, tokens_out = _result_usage(router_result)
        model_used.extend(_result_model_names(router_result))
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
            "Address the latest question directly.",
            input_data.emit,
            input_data.history,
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
        ReviewMode.SECURITY: {"secret", "security"},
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
    if mode == ReviewMode.SECURITY and findings and not any(f.file in answer for f in findings):
        # Some providers put the entire review in the structured findings and return
        # only an introduction as prose. Surface the cited observations in that case.
        highlights = sorted(findings, key=lambda f: (
            ["critical", "high", "medium", "low", "info"].index(f.severity)
        ))
        answer = report.redactor.redact("\n".join(
            f"- `{f.file}:{f.line_start}` ({f.severity}): {f.explanation}"
            for f in highlights[:3]
        ))
    # Persist the exchange: explicit session, or create one so the caller can follow up.
    session_id = input_data.request.session_id
    try:
        if session_id is None:
            session_id = store.create_session(
                input_data.auth.key_id,
                input_data.repo.repo_id,
                query[:80],
            )
        store.append_exchange(
            session_id,
            input_data.auth.key_id,
            query,
            answer,
            findings,
        )
    except FileNotFoundError:
        # Session vanished mid-request (deleted concurrently): start a fresh one.
        session_id = store.create_session(
            input_data.auth.key_id,
            input_data.repo.repo_id,
            query[:80],
        )
        store.append_exchange(
            session_id,
            input_data.auth.key_id,
            query,
            answer,
            findings,
        )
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
