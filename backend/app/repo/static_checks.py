import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from importlib.util import find_spec
from pathlib import Path

from pydantic import ValidationError

from app.config import get_settings
from app.repo.indexer import index_repo
from app.repo.loader import IngestedRepo
from app.schemas import Finding, Severity

SECRET_ASSIGNMENT = re.compile(
    r"(?i)((?:api[_-]?key|token|password|secret)\s*[:=]\s*['\"]?)[A-Za-z0-9_./+=-]{8,}"
)
BEARER_TOKEN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
ACCESS_TOKEN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}|"
    r"sk-[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{30,})\b"
)
PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?"
    r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    re.DOTALL,
)


@dataclass
class SecretRedactor:
    secrets: set[str] = field(default_factory=set)
    secret_lines: dict[str, set[int]] = field(default_factory=dict)

    def add(self, value: str) -> None:
        if len(value.strip()) >= 4:
            self.secrets.add(value.strip())

    def redact(self, text: str) -> str:
        for secret in sorted(self.secrets, key=len, reverse=True):
            text = text.replace(secret, "[REDACTED]")
        text = SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", text)
        text = BEARER_TOKEN.sub("Bearer [REDACTED]", text)
        text = ACCESS_TOKEN.sub("[REDACTED]", text)
        return PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", text)

    def redact_file(self, text: str, relative: str, start_line: int) -> str:
        lines = text.splitlines()
        secret_lines = self.secret_lines.get(relative, set())
        for offset, line in enumerate(lines):
            if start_line + offset in secret_lines:
                lines[offset] = "[REDACTED SECRET LINE]"
            else:
                lines[offset] = self.redact(line)
        return "\n".join(lines)


@dataclass
class StaticReport:
    findings: list[Finding]
    scanners_ran: list[str]
    scanners_skipped: list[str]
    redactor: SecretRedactor
    symbols: dict[str, list[dict[str, object]]] = field(default_factory=dict)
    cache_hit: bool = False


def _source_evidence(repo: IngestedRepo, relative: str, start: int, end: int) -> str:
    path = (repo.root / relative).resolve()
    if not path.is_relative_to(repo.root.resolve()) or not path.is_file():
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    first = max(0, start - 2)
    last = min(len(lines), max(start, end) + 1)
    return "\n".join(lines[first:last])[:2000]


def _normalize_path(repo: IngestedRepo, path: str) -> str | None:
    candidate = Path(path)
    if candidate.is_absolute():
        try:
            candidate = candidate.resolve().relative_to(repo.root.resolve())
        except ValueError:
            return None
    normalized = candidate.as_posix().removeprefix("./")
    if not normalized or normalized.startswith("../"):
        return None
    return normalized


def _new_finding(
    repo: IngestedRepo,
    redactor: SecretRedactor,
    *,
    path: str,
    line_start: int,
    line_end: int,
    severity: Severity,
    category: str,
    explanation: str,
    evidence: str | None = None,
) -> Finding | None:
    relative = _normalize_path(repo, path)
    if relative is None or relative not in repo.files:
        return None
    start = max(1, line_start)
    end = max(start, line_end)
    snippet = _source_evidence(repo, relative, start, end) if evidence is None else evidence
    return Finding(
        file=relative,
        line_start=start,
        line_end=end,
        evidence_snippet=redactor.redact_file(snippet, relative, start),
        severity=severity,
        explanation=redactor.redact(explanation),
        category=category,
    )


def _run_json(
    name: str,
    command: list[str],
    cwd: Path,
    accepted_codes: set[int],
    timeout: int = 45,
) -> tuple[object | None, str | None]:
    if command[0] == sys.executable and len(command) > 2 and command[1] == "-m":
        if find_spec(command[2]) is None:
            return None, f"{name}: Python module {command[2]} is not installed"
    elif shutil.which(command[0]) is None:
        return None, f"{name}: executable not installed"
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"{name}: timed out after {timeout}s"
    except OSError as error:
        return None, f"{name}: could not start ({type(error).__name__})"
    if result.returncode not in accepted_codes:
        reason = result.stderr[-400:].strip() or f"exit code {result.returncode}"
        return None, f"{name}: {reason}"
    try:
        return json.loads(result.stdout or "[]"), None
    except json.JSONDecodeError:
        return None, f"{name}: returned invalid JSON"


def _gitleaks(
    repo: IngestedRepo,
    findings: list[Finding],
    redactor: SecretRedactor,
    ran: list[str],
    skipped: list[str],
) -> None:
    executable = shutil.which("gitleaks")
    if executable is None:
        skipped.append("gitleaks: executable not installed")
        return
    with tempfile.TemporaryDirectory(prefix="gitleaks-report-") as temporary:
        report_path = Path(temporary) / "report.json"
        try:
            result = subprocess.run(
                [
                    executable,
                    "detect",
                    "--source",
                    str(repo.root),
                    "--no-git",
                    "--report-format",
                    "json",
                    "--report-path",
                    str(report_path),
                ],
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
        except subprocess.TimeoutExpired:
            skipped.append("gitleaks: timed out after 45s")
            return
        except OSError as error:
            skipped.append(f"gitleaks: could not start ({type(error).__name__})")
            return
        if result.returncode not in {0, 1}:
            skipped.append(f"gitleaks: {result.stderr[-400:].strip() or 'scanner failed'}")
            return
        if not report_path.exists() and result.returncode == 1:
            skipped.append("gitleaks: returned a leak status without a report")
            return
        try:
            records = (
                json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else []
            )
        except json.JSONDecodeError:
            skipped.append("gitleaks: returned invalid JSON")
            return
    ran.append("gitleaks")
    for record in records:
        secret = str(record.get("Secret", ""))
        match = str(record.get("Match", ""))
        redactor.add(secret)
        redactor.add(match)
        path = str(record.get("File", ""))
        try:
            line = int(record.get("StartLine") or 1)
            line_end = int(record.get("EndLine") or line)
        except (TypeError, ValueError):
            line = line_end = 1
        relative = _normalize_path(repo, path)
        if relative is not None:
            redactor.secret_lines.setdefault(relative, set()).update(
                range(line, max(line, line_end) + 1)
            )
        finding = _new_finding(
            repo,
            redactor,
            path=path,
            line_start=line,
            line_end=line_end,
            severity=Severity.CRITICAL,
            category="secret",
            explanation=f"Potential secret detected by gitleaks ({record.get('RuleID', 'rule')}).",
        )
        if finding is not None:
            findings.append(finding)


def _python_tools(
    repo: IngestedRepo,
    findings: list[Finding],
    redactor: SecretRedactor,
    ran: list[str],
    skipped: list[str],
) -> None:
    python_files = [path for path in repo.files if path.lower().endswith(".py")]
    if not python_files:
        return

    ruff, issue = _run_json(
        "ruff",
        ["ruff", "check", "--output-format", "json", "."],
        repo.root,
        {0, 1},
    )
    if issue:
        skipped.append(issue)
    else:
        ran.append("ruff")
        for item in ruff:
            location = item.get("location", {})
            finding = _new_finding(
                repo,
                redactor,
                path=item.get("filename", ""),
                line_start=location.get("row", 1),
                line_end=item.get("end_location", {}).get("row", location.get("row", 1)),
                severity=Severity.LOW,
                category="lint",
                explanation=f"ruff {item.get('code', '')}: {item.get('message', 'Lint issue')}",
            )
            if finding:
                findings.append(finding)

    bandit, issue = _run_json(
        "bandit",
        [sys.executable, "-m", "bandit", "-r", ".", "-f", "json", "-q"],
        repo.root,
        {0, 1},
    )
    if issue:
        skipped.append(issue)
    else:
        ran.append("bandit")
        for item in bandit.get("results", []):
            severity_name = str(item.get("issue_severity", "LOW")).upper()
            severity = (
                Severity.HIGH
                if severity_name == "HIGH"
                else Severity.MEDIUM
                if severity_name == "MEDIUM"
                else Severity.LOW
            )
            finding = _new_finding(
                repo,
                redactor,
                path=item.get("filename", ""),
                line_start=item.get("line_number", 1),
                line_end=item.get("line_number", 1),
                severity=severity,
                category="security",
                explanation=f"bandit: {item.get('issue_text', 'Security concern')}",
            )
            if finding:
                findings.append(finding)

    cc, issue = _run_json(
        "radon-cc",
        [sys.executable, "-m", "radon", "cc", "-j", "-n", "C", "."],
        repo.root,
        {0},
    )
    if issue:
        skipped.append(issue)
    else:
        ran.append("radon-cc")
        for filename, blocks in cc.items():
            for block in blocks:
                finding = _new_finding(
                    repo,
                    redactor,
                    path=filename,
                    line_start=block.get("lineno", 1),
                    line_end=block.get("endline", block.get("lineno", 1)),
                    severity=Severity.MEDIUM,
                    category="complexity",
                    explanation=(
                        f"radon reports cyclomatic complexity {block.get('complexity')} "
                        f"(rank {block.get('rank')}) for {block.get('name', 'this block')}."
                    ),
                )
                if finding:
                    findings.append(finding)

    mi, issue = _run_json(
        "radon-mi",
        [sys.executable, "-m", "radon", "mi", "-j", "."],
        repo.root,
        {0},
    )
    if issue:
        skipped.append(issue)
    else:
        ran.append("radon-mi")
        for filename, entry in mi.items():
            if entry.get("rank") in {"C", "D", "E"}:
                finding = _new_finding(
                    repo,
                    redactor,
                    path=filename,
                    line_start=1,
                    line_end=1,
                    severity=Severity.LOW,
                    category="maintainability",
                    explanation=(
                        f"radon maintainability index is {entry.get('mi')} "
                        f"(rank {entry.get('rank')})."
                    ),
                )
                if finding:
                    findings.append(finding)


def _javascript_tool(
    repo: IngestedRepo,
    findings: list[Finding],
    redactor: SecretRedactor,
    ran: list[str],
    skipped: list[str],
) -> None:
    if not any(path.lower().endswith((".js", ".jsx", ".ts", ".tsx")) for path in repo.files):
        return
    npx = shutil.which("npx.cmd") or shutil.which("npx")
    if npx is None:
        skipped.append("oxlint: npx executable not installed")
        return
    command = [npx, "--yes", "oxlint@latest", "-f", "json", "."]
    if os.name == "nt":
        command = [
            os.environ.get("COMSPEC", "cmd.exe"),
            "/d",
            "/c",
            subprocess.list2cmdline(command),
        ]
    output, issue = _run_json(
        "oxlint",
        command,
        repo.root,
        {0, 1},
        timeout=60,
    )
    if issue:
        skipped.append(issue)
        return
    ran.append("oxlint")
    diagnostics = output if isinstance(output, list) else output.get("diagnostics", [])
    for item in diagnostics:
        location = item.get("labels", [{}])[0].get("span", {})
        finding = _new_finding(
            repo,
            redactor,
            path=item.get("filename", item.get("filePath", "")),
            line_start=location.get("start_line", 1),
            line_end=location.get("end_line", location.get("start_line", 1)),
            severity=Severity.LOW,
            category="lint",
            explanation=f"oxlint: {item.get('message', 'Lint issue')}",
        )
        if finding:
            findings.append(finding)


def _semgrep_tool(
    repo: IngestedRepo,
    findings: list[Finding],
    redactor: SecretRedactor,
    ran: list[str],
    skipped: list[str],
) -> None:
    if shutil.which("semgrep") is None:
        skipped.append("semgrep: executable not installed")
        return
    output, issue = _run_json(
        "semgrep",
        ["semgrep", "scan", "--json", "--quiet", "--config", "auto", "."],
        repo.root,
        {0, 1},
        timeout=60,
    )
    if issue:
        skipped.append(issue)
        return
    ran.append("semgrep")
    for item in output.get("results", []):
        extra = item.get("extra", {})
        severity_name = str(extra.get("severity", "INFO")).upper()
        severity = (
            Severity.HIGH
            if severity_name == "ERROR"
            else Severity.MEDIUM
            if severity_name == "WARNING"
            else Severity.LOW
        )
        start = item.get("start", {})
        end = item.get("end", {})
        finding = _new_finding(
            repo,
            redactor,
            path=item.get("path", ""),
            line_start=start.get("line", 1),
            line_end=end.get("line", start.get("line", 1)),
            severity=severity,
            category="security",
            explanation=(
                f"semgrep {extra.get('check_id', 'rule')}: "
                f"{extra.get('message', 'Potential issue')}"
            ),
        )
        if finding:
            findings.append(finding)


def _read_cached_report(path: Path) -> tuple[StaticReport | None, str | None]:
    if not path.is_file():
        return None, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        redactor = SecretRedactor(
            secret_lines={
                relative: set(lines) for relative, lines in data.get("secret_lines", {}).items()
            }
        )
        findings = [Finding.model_validate(item) for item in data["findings"]]
        return (
            StaticReport(
                findings,
                data["scanners_ran"],
                data["scanners_skipped"],
                redactor,
                data.get("symbols", {}),
                cache_hit=True,
            ),
            None,
        )
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValidationError) as error:
        return None, f"static-cache: invalid cached report ({type(error).__name__}); rescanning"


def run_static_checks(repo: IngestedRepo) -> StaticReport:
    cache_path = repo.root.parent / "static_report.json"
    cached, cache_issue = _read_cached_report(cache_path)
    if cached is not None:
        return cached
    findings: list[Finding] = []
    ran: list[str] = []
    skipped = [cache_issue] if cache_issue else []
    redactor = SecretRedactor()
    _gitleaks(repo, findings, redactor, ran, skipped)
    _python_tools(repo, findings, redactor, ran, skipped)
    _javascript_tool(repo, findings, redactor, ran, skipped)
    _semgrep_tool(repo, findings, redactor, ran, skipped)
    index = index_repo(repo)
    findings.extend(
        Finding(
            **{
                **finding.model_dump(),
                "evidence_snippet": redactor.redact_file(
                    finding.evidence_snippet, finding.file, finding.line_start - 1
                ),
            }
        )
        for finding in index.findings
    )
    if any(reason.startswith("tree-sitter: native parser") for reason in index.skipped):
        skipped.extend(index.skipped)
    else:
        ran.append("tree-sitter")
        skipped.extend(index.skipped)
    if len(findings) > get_settings().max_static_findings:
        findings = findings[: get_settings().max_static_findings]
        skipped.append(f"static findings capped at {get_settings().max_static_findings} records")
    report = StaticReport(findings, ran, skipped, redactor, index.symbols)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_data = {
        "findings": [finding.model_dump(mode="json") for finding in findings],
        "scanners_ran": ran,
        "scanners_skipped": skipped,
        "symbols": index.symbols,
        "secret_lines": {
            relative: sorted(lines) for relative, lines in redactor.secret_lines.items()
        },
    }
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        prefix=".static-report-",
        suffix=".tmp",
        dir=cache_path.parent,
        delete=False,
    ) as output:
        output.write(json.dumps(cache_data))
        temporary = Path(output.name)
    try:
        os.replace(temporary, cache_path)
    finally:
        temporary.unlink(missing_ok=True)
    return report
