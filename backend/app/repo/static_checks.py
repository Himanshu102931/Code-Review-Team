import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from importlib.metadata import PackageNotFoundError, version
from importlib.util import find_spec
from pathlib import Path

from pydantic import ValidationError

from app.config import get_settings
from app.repo.indexer import RepoIndex, index_repo
from app.repo.loader import SELECTION_REVISION, IngestedRepo, reserve_cache
from app.repo.python_calls import inspect_calls
from app.schemas import Finding, Severity

SECRET_ASSIGNMENT = re.compile(
    r"(?i)((?:api[_-]?key|token|password|secret)\s*[:=]\s*['\"]?)([A-Za-z0-9_./+=-]{8,})"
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
        text = PRIVATE_KEY.sub(
            lambda m: "[REDACTED PRIVATE KEY]" + "\n" * m.group().count("\n"), text
        )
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


def scanner_availability() -> dict[str, str]:
    """Explicit availability of every scanner, for readiness reporting and docs."""
    settings = get_settings()
    try:
        from tree_sitter_language_pack import Pack  # noqa: F401

        tree_sitter = "available"
    except ImportError:
        tree_sitter = "missing"
    return {
        "gitleaks": "available" if shutil.which("gitleaks") else "missing",
        "ripgrep": "available" if shutil.which("rg") else "missing",
        "ruff": "available" if shutil.which("ruff") or find_spec("ruff") else "missing",
        "bandit": "available" if find_spec("bandit") else "missing",
        "radon": "available" if find_spec("radon") else "missing",
        "semgrep": "available" if shutil.which("semgrep") else "missing",
        "tree-sitter": tree_sitter,
        "oxlint": (
            "disabled"
            if not settings.oxlint_enabled
            else "available"
            if shutil.which("oxlint")
            else "missing"
        ),
    }


def _evidence_start_line(finding: Finding) -> int:
    """First source line of a finding's evidence snippet (evidence includes context lines)."""
    return max(1, finding.line_start - 1)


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
    rule: str,
    evidence: str | None = None,
) -> Finding | None:
    relative = _normalize_path(repo, path)
    if relative is None or relative not in repo.files:
        return None
    start = max(1, line_start)
    end = max(start, line_end)
    snippet = _source_evidence(repo, relative, start, end) if evidence is None else evidence
    return Finding(
        rule=rule,
        file=relative,
        line_start=start,
        line_end=end,
        evidence_snippet=redactor.redact_file(snippet, relative, max(1, start - 1)),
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
            [str(cwd.resolve()) if arg == "." else arg for arg in command],
            cwd=cwd.parent,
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
        reason = f"exit code {result.returncode}"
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
        config = Path(temporary) / "rules.toml"
        config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
        ignore = Path(temporary) / "empty.ignore"
        ignore.touch()
        report_path = Path(temporary) / "report.json"
        try:
            result = subprocess.run(
                [
                    executable,
                    "detect",
                    "--source",
                    str(repo.root),
                    "--no-git",
                    "--config",
                    str(config),
                    "--gitleaks-ignore-path",
                    str(ignore),
                    "--ignore-gitleaks-allow",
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
            skipped.append("gitleaks: scanner failed")
            return
        if not report_path.exists():
            skipped.append("gitleaks: did not produce a report")
            return
        try:
            records = (
                json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else []
            )
        except json.JSONDecodeError:
            skipped.append("gitleaks: returned invalid JSON")
            return
    if not isinstance(records, list) or any(not isinstance(r, dict) for r in records):
        skipped.append("gitleaks: malformed report")
        return
    ran.append("gitleaks")
    for record in records:
        rule = str(record.get("RuleID", "rule"))
        generic = rule.startswith("generic-")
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
            severity=Severity.MEDIUM if generic else Severity.CRITICAL,
            rule=f"gitleaks:{rule}",
            category="secret",
            explanation=(
                f"Secret candidate ({rule}). Verify whether this is a real credential."
                if generic
                else f"Potential secret detected by gitleaks ({rule})."
            ),
        )
        if finding is not None:
            findings.append(finding)


def _test_file(path: str) -> bool:
    path = path.replace("\\", "/").lower()
    pattern = (r"(^|/)(tests?|__tests__|fixtures?|__fixtures__)/"
               r"|(^|/)test_|_test\.py$|\.(test|spec)\.")
    return bool(re.search(pattern, path))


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

    ruff_executable = shutil.which("ruff")
    ruff_command = [ruff_executable] if ruff_executable else [sys.executable, "-m", "ruff"]
    ruff_command.extend(["check", "--isolated", "--no-cache", "--output-format", "json", "."])
    ruff, issue = _run_json("ruff", ruff_command, repo.root, {0, 1})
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
                rule=f"ruff:{item.get('code')}",
                explanation=f"ruff {item.get('code', '')}: {item.get('message', 'Lint issue')}",
            )
            if finding:
                findings.append(finding)

    bandit, issue = _run_json(
        "bandit",
        [
            sys.executable,
            "-m",
            "bandit",
            "--ignore-nosec",
            "--ini",
            os.devnull,
            "-r",
            ".",
            "-f",
            "json",
            "-q",
        ],
        repo.root,
        {0, 1},
    )
    if issue:
        skipped.append(issue)
    else:
        ran.append("bandit")
        command_risks: dict[str, set[int]] = {}
        for item in bandit.get("results", []):
            rule = item.get("test_id")
            if rule == "B101" and _test_file(item.get("filename", "")):
                continue
            relative = _normalize_path(repo, item["filename"])
            if relative not in repo.files:
                continue
            note = rule in {"B404", "B603", "B607"}
            # Bandit also reports escaping-only XML imports and type-narrowing assertions.
            line = item.get("code", "")
            current = next((text.split(" ", 1)[-1].strip() for text in line.splitlines()
                            if text.startswith(f"{item['line_number']} ")), "")
            if rule == "B406" and re.fullmatch(
                r"from xml\.sax\.saxutils import (?:escape|quoteattr)(?:, (?:escape|quoteattr))*",
                current,
            ):
                note = True
            if rule == "B101" and re.fullmatch(r"assert \w+\.stdout is not None", current):
                note = True
            if rule in {"B603", "B607"}:
                if relative not in command_risks:
                    command_risks[relative] = inspect_calls((repo.root / relative).read_bytes())[1]
                note = item["line_number"] not in command_risks[relative]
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
                severity=Severity.INFO if note else severity,
                category="note" if note else "security",
                rule=f"Bandit {rule}",
                explanation=f"Bandit {rule}: {item.get('issue_text', 'Security concern')}",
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
                    rule="radon:cyclomatic-complexity",
                    explanation=(
                        f"radon reports cyclomatic complexity {block.get('complexity')} "
                        f"(rank {block.get('rank')}) for {block.get('name', 'this block')}. "
                        "Cyclomatic complexity counts branches; it is not a Big-O runtime bound."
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
                    rule="radon:maintainability",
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
    if not get_settings().oxlint_enabled:
        skipped.append("oxlint: disabled by configuration")
        return
    executable = shutil.which("oxlint")
    if not executable:
        skipped.append("oxlint: preinstalled executable required")
        return
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / "oxlint.json"
        config.write_text("{}", encoding="utf-8")
        output, issue = _run_json(
            "oxlint",
            [executable, "--config", str(config), "--no-ignore", "-f", "json", "."],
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
            rule=f"oxlint:{item.get('code') or item.get('message')}",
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
    rules = get_settings().semgrep_rules
    if not rules or not rules.is_file() or rules.resolve().is_relative_to(repo.root.resolve()):
        skipped.append("semgrep: configure a trusted local SEMGREP_RULES file")
        return
    output, issue = _run_json(
        "semgrep",
        [
            "semgrep",
            "scan",
            "--json",
            "--quiet",
            "--config",
            str(rules.resolve()),
            "--metrics=off",
            ".",
        ],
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
            rule=f"semgrep:{item.get('check_id', 'rule')}",
            explanation=(
                f"semgrep {extra.get('check_id', 'rule')}: "
                f"{extra.get('message', 'Potential issue')}"
            ),
        )
        if finding:
            findings.append(finding)


def _derive_secrets(repo: IngestedRepo, secret_lines: dict[str, set[int]]) -> set[str]:
    """Reconstruct exact secret values from the flagged source lines of a cached report.

    The cache never stores raw secret values; it stores only file/line pointers, and the
    values are re-read from the (already access-controlled) repository cache so redaction
    behaves identically on a cache hit as on a first scan.
    """
    secrets: set[str] = set()
    for relative, numbers in secret_lines.items():
        path = repo.root / relative
        if not path.is_file():
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for number in sorted(numbers):
            if not 1 <= number <= len(lines):
                continue
            line = lines[number - 1]
            secrets.update(match.group(2) for match in SECRET_ASSIGNMENT.finditer(line))
            secrets.update(ACCESS_TOKEN.findall(line))
            for match in BEARER_TOKEN.finditer(line):
                secrets.add(match.group(0).split(None, 1)[1])
    return {value for value in secrets if len(value.strip()) >= 4}


def _fingerprint() -> str:
    settings = get_settings()
    profile = {
        "revision": 6,
        "selection_revision": SELECTION_REVISION,
        "limit": settings.max_static_findings,
        "tools": scanner_availability(),
        "oxlint": settings.oxlint_version,
    }
    for package in (
        "ruff",
        "radon",
        "bandit",
        "tree-sitter",
        "tree-sitter-language-pack",
        "tree-sitter-python",
        "tree-sitter-typescript",
        "tree-sitter-javascript",
    ):
        try:
            profile[package] = version(package)
        except PackageNotFoundError:
            profile[package] = None
    for tool in ("gitleaks", "ruff", "oxlint", "semgrep"):
        path = shutil.which(tool)
        if path:
            profile[tool + "_binary"] = (path, Path(path).stat().st_mtime_ns)
    if settings.semgrep_rules and settings.semgrep_rules.is_file():
        profile["rules"] = hashlib.sha256(settings.semgrep_rules.read_bytes()).hexdigest()
    try:
        from tree_sitter_language_pack import Pack

        profile["grammars"] = sorted(Pack.new().downloaded_languages())
    except Exception:
        profile["grammars"] = None
    return hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()


def _read_cached_report(repo: IngestedRepo, path: Path) -> tuple[StaticReport | None, str | None]:
    if not path.is_file():
        return None, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("fingerprint") != _fingerprint():
            return None, None
        secret_lines = {
            relative: set(lines) for relative, lines in data.get("secret_lines", {}).items()
        }
        redactor = SecretRedactor(
            secrets=_derive_secrets(repo, secret_lines),
            secret_lines=secret_lines,
        )
        findings = [Finding.model_validate(item) for item in data["findings"]]
        # Re-apply redaction on read: a cached report can never bypass masking.
        findings = [
            finding.model_copy(
                update={
                    "evidence_snippet": redactor.redact_file(
                        finding.evidence_snippet,
                        finding.file,
                        _evidence_start_line(finding),
                    ),
                    "explanation": redactor.redact(finding.explanation),
                }
            )
            for finding in findings
        ]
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


def read_cached_report(repo: IngestedRepo) -> StaticReport | None:
    """Read a valid cached scan report without running any scanner."""
    report, _issue = _read_cached_report(repo, repo.root.parent / "static_report.json")
    return report


def _run_group(function, repo: IngestedRepo, redactor: SecretRedactor):
    findings: list[Finding] = []
    ran: list[str] = []
    skipped: list[str] = []
    try:
        function(repo, findings, redactor, ran, skipped)
    except Exception as error:  # a broken scanner degrades to "skipped", never crashes a review
        skipped.append(f"{function.__name__}: failed ({type(error).__name__})")
    return findings, ran, skipped


def run_static_checks(repo: IngestedRepo) -> StaticReport:
    cache_path = repo.root.parent / "static_report.json"
    cached, cache_issue = _read_cached_report(repo, cache_path)
    if cached is not None:
        return cached
    redactor = SecretRedactor()
    # Gitleaks runs first so its secrets are known before any snippet is redacted.
    secret_findings: list[Finding] = []
    secret_ran: list[str] = []
    secret_skipped: list[str] = []
    _gitleaks(repo, secret_findings, redactor, secret_ran, secret_skipped)

    # Stay within one worker's memory budget and keep scanner order deterministic.
    groups = [
        _run_group(tool, repo, redactor)
        for tool in (_python_tools, _javascript_tool, _semgrep_tool)
    ]
    try:
        index = index_repo(repo)
    except Exception as error:
        index = RepoIndex([], [f"tree-sitter: index failed ({type(error).__name__})"], {})

    findings = secret_findings + [finding for group in groups for finding in group[0]]
    ran = secret_ran + [name for group in groups for name in group[1]]
    skipped = secret_skipped + [reason for group in groups for reason in group[2]]

    findings.extend(index.findings)
    if cache_issue:
        skipped.append(cache_issue)
    skipped.extend(index.skipped)
    if index.parsed:
        ran.append("tree-sitter")
    elif not index.skipped:
        skipped.append("tree-sitter: no supported source files")

    # Final redaction pass over every finding, regardless of which scanner produced it.
    findings = [
        finding.model_copy(
            update={
                "evidence_snippet": redactor.redact_file(
                    finding.evidence_snippet, finding.file, _evidence_start_line(finding)
                ),
                "explanation": redactor.redact(finding.explanation),
            }
        )
        for finding in findings
    ]

    findings = list({(f.file, f.line_start, f.rule): f for f in findings}.values())
    if len(findings) > get_settings().max_static_findings:
        findings = findings[: get_settings().max_static_findings]
        skipped.append(f"static findings capped at {get_settings().max_static_findings} records")
    report = StaticReport(findings, ran, skipped, redactor, index.symbols)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_data = {
        "fingerprint": _fingerprint(),
        "findings": [finding.model_dump(mode="json") for finding in findings],
        "scanners_ran": ran,
        "scanners_skipped": skipped,
        "symbols": index.symbols,
        "secret_lines": {
            relative: sorted(lines) for relative, lines in redactor.secret_lines.items()
        },
    }
    serialized = json.dumps(cache_data)
    try:
        reserve_cache(cache_path.parent, len(serialized))
    except ValueError:
        skipped.append("Cache full: report was not saved")
        return report
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        prefix=".static-report-",
        suffix=".tmp",
        dir=cache_path.parent,
        delete=False,
    ) as output:
        output.write(serialized)
        temporary = Path(output.name)
    try:
        os.replace(temporary, cache_path)
    finally:
        temporary.unlink(missing_ok=True)
    return report
