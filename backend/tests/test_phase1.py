import io
import stat
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from conftest import build_zip
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from app.agents.models import make_agent
from app.agents.router import RouteResult
from app.agents.team import _analysis_context, _redact_rg_lines
from app.auth import AuthContext, issue_key, list_keys, revoke_key, verify_and_record
from app.config import get_settings
from app.repo.indexer import index_repo
from app.repo.loader import get_repo, ingest_zip
from app.repo.static_checks import (
    SecretRedactor,
    StaticReport,
    run_static_checks,
)
from app.schemas import Finding, ReviewMode, Severity

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "mini_buggy"


def _zip_fixture() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in FIXTURE_ROOT.rglob("*"):
            if path.is_file():
                archive.write(path, path.relative_to(FIXTURE_ROOT).as_posix())
    return buffer.getvalue()


@pytest.fixture
def isolated_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for provider in ("GEMINI", "GROQ", "OPENROUTER"):
        monkeypatch.setenv(f"{provider}_API_KEY", "")
    monkeypatch.setenv("OXLINT_ENABLED", "false")
    monkeypatch.setenv("API_KEY_DB", str(tmp_path / "api.db"))
    monkeypatch.setenv("REPO_CACHE_DIR", str(tmp_path / "repos"))
    monkeypatch.setenv("MAX_ZIP_MB", "1")
    monkeypatch.setenv("MAX_REPO_BYTES", "2000000")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.mark.parametrize("mode", ReviewMode)
def test_context_keeps_readme_and_named_source_without_matches(
    isolated_settings, monkeypatch, mode
):
    repo = ingest_zip(_zip_fixture())
    report = StaticReport([], ["gitleaks"], [], SecretRedactor())
    monkeypatch.setattr("app.agents.team.search_repo", lambda *_: ([], False))
    context = _analysis_context(repo, report, mode, "Explain buggy.py")
    for name in ("README.md", "buggy.py"):
        first_line = (repo.root / name).read_text(encoding="utf-8").splitlines()[0]
        assert f"{name}:\n{first_line}" in context


def test_api_keys_are_hashed_and_revocable(isolated_settings: None) -> None:
    key_id, raw_key = issue_key("test")
    assert raw_key not in str(list_keys())
    assert verify_and_record(raw_key, "/v1/health") == key_id
    assert revoke_key(key_id)
    with pytest.raises(HTTPException) as error:
        verify_and_record(raw_key, "/v1/health")
    assert error.value.status_code == 401


def test_zip_path_traversal_and_symlinks_are_rejected(isolated_settings: None) -> None:
    traversal = io.BytesIO()
    with zipfile.ZipFile(traversal, "w") as archive:
        archive.writestr("../escape.py", "print('no')")
    with pytest.raises(ValueError, match="Unsafe ZIP path"):
        ingest_zip(traversal.getvalue())

    symlink = io.BytesIO()
    with zipfile.ZipFile(symlink, "w") as archive:
        info = zipfile.ZipInfo("link.py")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "../outside.py")
    with pytest.raises(ValueError, match="symlink"):
        ingest_zip(symlink.getvalue())


def test_secret_redaction_masks_exact_secret_lines() -> None:
    redactor = SecretRedactor(secret_lines={"src/key.py": {3}})
    text = "first = 1\nAPI_KEY = 'visible-secret-value'\nlast = 2"
    masked = redactor.redact_file(text, "src/key.py", 2)
    assert "visible-secret-value" not in masked
    assert "[REDACTED SECRET LINE]" in masked


def test_bounded_rg_results_mask_gitleaks_lines(isolated_settings: None) -> None:
    repo = ingest_zip(_zip_fixture())
    report = StaticReport(
        [],
        [],
        [],
        SecretRedactor(secret_lines={"buggy.py": {3}}),
    )
    safe = _redact_rg_lines(
        ["buggy.py:3: API_TOKEN = 'test-only-placeholder-not-a-real-token'"],
        report,
        repo,
    )
    assert "test-only-placeholder-not-a-real-token" not in safe[0]


def test_ast_finds_nested_loops_and_recursion(isolated_settings: None) -> None:
    source = (Path(__file__).parent / "fixtures" / "mini_buggy" / "buggy.py").read_text(
        encoding="utf-8"
    )
    repo = ingest_zip(build_zip({"buggy.py": source}))
    index = index_repo(repo)
    if any("native parser import failed" in reason for reason in index.skipped):
        pytest.skip("Tree-sitter native extension is blocked by local application control")
    assert not index.skipped
    assert any("Nested iteration" in finding.explanation for finding in index.findings)
    assert any("calls itself" in finding.explanation for finding in index.findings)
    assert index.symbols["buggy.py"]


def test_static_report_is_cached_and_secret_evidence_is_masked(
    isolated_settings: None,
) -> None:
    repo = ingest_zip(_zip_fixture())
    first = run_static_checks(repo)
    second = run_static_checks(get_repo(repo.repo_id))
    assert not first.cache_hit
    assert second.cache_hit
    assert all("ghp_0123456789abcdef" not in f.evidence_snippet for f in first.findings)
    assert "ghp_0123456789abcdef" not in (repo.root.parent / "static_report.json").read_text(
        encoding="utf-8"
    )


def test_findings_require_all_citation_fields() -> None:
    with pytest.raises(ValidationError):
        Finding(
            file="file.py",
            line_start=1,
            line_end=1,
            severity=Severity.HIGH,
            explanation="Missing evidence",
        )


@pytest.mark.parametrize("provider", ["gemini", "groq", "openrouter"])
async def test_byok_agent_configuration(provider: str) -> None:
    auth = AuthContext("test", provider, SecretStr("fake-local-provider-key"))
    agent, plan = make_agent(RouteResult, auth, "router", "Classify only.")
    try:
        assert type(agent).__name__ == "Agent"
        assert plan.names[0].startswith(f"{provider}:")
    finally:
        await plan.close()


def test_api_health_auth_and_ingest_smoke(isolated_settings: None) -> None:
    from app.main import app

    key_id, raw_key = issue_key("smoke")
    assert key_id
    with TestClient(app) as client:
        assert client.get("/v1/health").json() == {"status": "ok"}
        assert client.get("/docs").status_code == 200
        denied = client.post("/v1/repos/ingest")
        assert denied.status_code == 401
        response = client.post(
            "/v1/repos/ingest",
            headers={"X-API-Key": raw_key},
            files={"file": ("mini_buggy.zip", _zip_fixture(), "application/zip")},
        )
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["file_count"] == 3
        assert result["repo_id"]
        assert result["telemetry"]["llm_calls"] == 0
        no_provider = client.post(
            "/v1/agent/ask",
            headers={"X-API-Key": raw_key},
            json={"repo_id": result["repo_id"], "query": "Review buggy.py"},
        )
        assert no_provider.status_code == 503
        error = no_provider.json()["detail"]
        assert error["telemetry"]["llm_calls"] == 0


def test_test_assert_filter_and_tsx(isolated_settings, monkeypatch):
    from app.repo import static_checks

    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for path in ["tests/demo.py", "main.py"]:
            archive.writestr(path, "assert True")
        archive.writestr("App.tsx", "<span>INDEX &amp; SCAN</span>")
    repo = ingest_zip(data.getvalue())
    assert index_repo(repo).parsed == 3
    results = [
        {"filename": name, "test_id": rule}
        for name, rule in [
            ("tests/demo.py", "B101"),
            ("main.py", "B101"),
            ("tests/demo.py", "B102"),
        ]
    ]
    monkeypatch.setattr(
        static_checks,
        "_run_json",
        lambda name, *args, **kw: (
            ({"results": results}, None) if name == "bandit" else (None, "mock")
        ),
    )
    findings = []
    static_checks._python_tools(repo, findings, SecretRedactor(), [], [])
    assert [f.file for f in findings] == ["main.py", "tests/demo.py"]
    monkeypatch.setattr("app.repo.indexer._parser", lambda lang: 1 / 0)
    broken = index_repo(repo)
    assert not broken.parsed and len(broken.skipped) == 2


def test_mask_multiline_and_generic_candidate(isolated_settings, monkeypatch):
    import json
    import subprocess

    from app.repo import static_checks

    repo = ingest_zip(_zip_fixture())
    redactor = SecretRedactor()
    block = "-----BEGIN PRIVATE KEY-----\nexample-line\n-----END PRIVATE KEY-----"
    assert "example-line" not in redactor.redact_file(block, "file", 1)

    def scan(command, **kwargs):
        report = Path(command[command.index("--report-path") + 1])
        report.write_text(
            json.dumps(
                [
                    {
                        "File": "buggy.py",
                        "StartLine": 1,
                        "RuleID": "generic-api-key",
                        "Secret": "example",
                    }
                ]
            )
        )
        return subprocess.CompletedProcess(command, 1)

    monkeypatch.setattr(static_checks.shutil, "which", lambda cmd: cmd)
    monkeypatch.setattr(subprocess, "run", scan)
    findings = []
    static_checks._gitleaks(repo, findings, redactor, [], [])
    assert "candidate" in findings[0].explanation
    assert findings[0].severity == Severity.MEDIUM
    assert "example" not in redactor.redact("example")


async def test_review_requires_secret_scan(monkeypatch):
    from types import SimpleNamespace

    from app.agents.team import _review

    async def emit(*args):
        pass

    monkeypatch.setattr(
        "app.agents.team.run_static_checks",
        lambda repo: StaticReport([], [], ["gitleaks"], SecretRedactor()),
    )
    with pytest.raises(ValueError, match="Gitleaks"):
        await _review(SimpleNamespace(repo=None, emit=emit))


def test_cors_preflight(isolated_settings):
    from app.main import app

    origin = get_settings().cors_origins.split(",")[0].strip()
    with TestClient(app) as client:
        for value, allowed in [(origin, True), ("https://unlisted.invalid", False)]:
            response = client.options(
                "/v1/sessions",
                headers={
                    "Origin": value,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "X-API-Key",
                },
            )
            assert ("access-control-allow-origin" in response.headers) is allowed


@pytest.mark.parametrize(
    "path",
    [
        "demo_test.py",
        "test_demo.py",
        "unit/tests/a.py",
        "web/client.spec.ts",
        "demo.test.js",
        r"pkg\tests\demo.py",
    ],
)
def test_test_paths(path):
    from app.repo.static_checks import _test_file

    assert _test_file(path)
    assert not _test_file("src/contest.py")

def test_scanner_preserves_concrete_risks_and_drops_loop_name_guesses(isolated_settings):
    source = """import sqlite3
import subprocess

def check(rows, db: sqlite3.Connection):
    value = input()
    for item in rows:
        rows.get(item)
        item.append(value)
        db.execute("SELECT 1"); db.execute("SELECT 2")
    subprocess.run(value, shell=True)
    db.execute(f"SELECT id FROM items WHERE name = '{value}'")
    subprocess.run(["git", "status"])
    subprocess.run([value])
"""
    report = run_static_checks(ingest_zip(build_zip({"sample.py": source})))
    issues = {(f.line_start, f.rule) for f in report.findings if f.category == "security"}
    assert (10, "Bandit B602") in issues
    assert (11, "Bandit B608") in issues
    assert (13, "Bandit B603") in issues
    assert not any(line in {2, 12} for line, _ in issues)
    loops = [f for f in report.findings if f.what == "Repeated database or network work."]
    assert [(f.line_start, f.severity) for f in loops] == [(9, Severity.MEDIUM)]
    assert not any(f.category == "complexity" and f.line_start in {7, 8} for f in report.findings)
