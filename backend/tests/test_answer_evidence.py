"""Evidence selection and prompt guidance for configuration and implementation questions."""

import json
from pathlib import Path

import pytest
from conftest import build_zip

from app.agents.prompts import SYSTEM_PROMPT
from app.agents.team import _query_windows, _summary_context
from app.config import get_settings
from app.repo import loader, static_checks
from app.repo.loader import IngestedRepo, get_repo, ingest_zip
from app.repo.static_checks import SecretRedactor, StaticReport, run_static_checks

pytestmark = pytest.mark.usefixtures("isolated_settings")

AUTH_SOURCE = '''"""Service authentication."""

API_KEY = "do-not-leak-this-value"
import hashlib
import hmac

# Pad the header so the implementation details sit beyond a 1500-character excerpt.
# These comments are deliberately long to model a real module with imports, helpers,
# key issuance and listing before the verification path.
# ---------------------------------------------------------------------------
# Key management is local to the service database. Raw keys are shown once.
# The service key is distinct from any provider credential used for model calls.
# ---------------------------------------------------------------------------
# A separate local-ui shortcut exists only for the trusted development launcher.
# It does not apply to normal API requests or the public website.
# ---------------------------------------------------------------------------
# Revocation is recorded by stamping revoked_at; there is no service-key expiry.
# Rate limiting uses a bounded window of recorded usage rows.
# ---------------------------------------------------------------------------


def issue_key(label: str) -> tuple[str, str]:
    return label, "issued-once"


def verify_and_record(raw_key: str) -> str:
    digest = hashlib.sha256(raw_key.encode()).hexdigest()
    rows = [{"id": "k1", "key_hash": digest}]
    for row in rows:
        if hmac.compare_digest(digest, row["key_hash"]):
            return row["id"]
    raise HTTPException(status_code=401, detail="Invalid API key")


def authenticate(x_api_key: str, x_provider_key: str | None) -> str:
    key_id = verify_and_record(x_api_key)
    return f"{key_id}:{bool(x_provider_key)}"
'''

PYPROJECT_SOURCE = (
    "# Padding comments keep the decisive declarations late in this file.\n"
    + ("# configuration notes: metadata, classifiers and build options\n" * 140)
    + """
# Configured command for the installed package.
[project.scripts]
fidget-run = "fidget.cli:main"

[project]
requires-python = ">=3.11"
"""
)

README_SOURCE = """# Fidget

Run `wrong-tool --serve` for a demo and use Python 3.7 locally.
"""

NOX_SOURCE = """import nox

@nox.session(python=["3.7", "3.8"])
def tests(session):
    session.run("pytest")
"""

CADDY_SOURCE = """{$DOMAIN} {
    handle /v1/* {
        request_body {
            max_size 71MB
        }
        reverse_proxy api:8000
    }
}
"""


def _config_repo() -> loader.IngestedRepo:
    return ingest_zip(
        build_zip(
            {
                "README.md": README_SOURCE,
                "noxfile.py": NOX_SOURCE,
                "pyproject.toml": PYPROJECT_SOURCE,
                "Caddyfile": CADDY_SOURCE,
                "notes": "UNKNOWN_EXTENSIONLESS_FILE = True\n",
            }
        )
    )


def test_summary_evidence_includes_query_matched_implementation_and_prompt_guards() -> None:
    repo = ingest_zip(
        build_zip(
            {
                "README.md": "# Demo\nUse a service key and an optional provider key.\n",
                "backend/app/auth.py": AUTH_SOURCE,
                "backend/app/other.py": "VALUE = 1\n",
                "backend/app/more.py": "VALUE = 2\n",
                "backend/app/extra.py": "VALUE = 3\n",
            }
        )
    )
    report = StaticReport(
        [],
        [],
        [],
        SecretRedactor(secret_lines={"backend/app/auth.py": {3}}),
    )
    context = _summary_context(repo, report, "How does authentication work?")
    assert "hashlib.sha256(raw_key.encode()).hexdigest()" in context
    assert "hmac.compare_digest(digest, row[\"key_hash\"])" in context
    assert "def authenticate(x_api_key: str, x_provider_key: str | None)" in context
    assert "do-not-leak-this-value" not in context
    assert "[REDACTED SECRET LINE]" in context
    assert len(context) <= 14000
    assert "describe only checks actually performed" in SYSTEM_PROMPT
    assert "never inferring behavior from imports, identifiers" in SYSTEM_PROMPT


def test_config_evidence_reaches_declarations_over_docs_and_test_matrices() -> None:
    repo = _config_repo()
    report = StaticReport([], [], [], SecretRedactor())
    assert "notes" not in repo.files
    assert "Caddyfile" in repo.files
    assert "pyproject.toml" in repo.files

    command = _summary_context(repo, report, "Where is the installed command configured?")
    assert "[project.scripts]" in command
    assert 'fidget-run = "fidget.cli:main"' in command
    assert "wrong-tool --serve" in command
    assert len(command) <= 14000

    python = _summary_context(repo, report, "What Python version is required and where declared?")
    assert 'requires-python = ">=3.11"' in python
    assert '@nox.session(python=["3.7", "3.8"])' in python
    assert len(python) <= 14000

    caddy = _summary_context(repo, report, "Where is the 71 MB request body limit configured?")
    assert "Caddyfile:\n" in caddy
    assert "request_body" in caddy
    assert "max_size 71MB" in caddy
    assert len(caddy) <= 14000
    assert "authoritative file, setting and" in SYSTEM_PROMPT
    assert "test matrices, CI settings and README examples" in SYSTEM_PROMPT


def test_caddyfile_is_scanned_by_gitleaks_and_redacted() -> None:
    # Assemble the synthetic token in memory so no source file stores a complete credential literal.
    token = "ghp_" + "0123456789abcdef" * 2 + "0123"
    repo = ingest_zip(
        build_zip({"Caddyfile": CADDY_SOURCE + f"# token {token}\n", "app.py": "VALUE = 1\n"})
    )
    report = run_static_checks(repo)
    assert "gitleaks" in report.scanners_ran
    assert any(
        finding.file == "Caddyfile" and finding.rule.startswith("gitleaks:")
        for finding in report.findings
    )
    context = _summary_context(repo, report, "Where is the request body limit configured?")
    assert "max_size 71MB" in context
    assert token not in context
    assert all(token not in finding.evidence_snippet for finding in report.findings)


def test_extensionless_config_keeps_caps_redaction_and_rejects_stale_cache() -> None:
    settings = get_settings()
    source = CADDY_SOURCE + 'API_KEY = "caddy-secret-value-1234"\n'
    data = build_zip({"Caddyfile": source, "app.py": "VALUE = 1\n", "notes": "ignored\n"})
    repo = ingest_zip(data)
    assert "Caddyfile" in repo.files
    assert "notes" not in repo.files

    secret_line = len(source.splitlines())
    redacted = _summary_context(
        repo,
        StaticReport([], [], [], SecretRedactor(secret_lines={"Caddyfile": {secret_line}})),
        "Where is the request body limit configured?",
    )
    assert "max_size 71MB" in redacted
    assert "caddy-secret-value-1234" not in redacted
    assert "[REDACTED SECRET LINE]" in redacted

    settings.max_file_bytes = 10
    with pytest.raises(ValueError, match="per-file"):
        ingest_zip(build_zip({"Caddyfile": CADDY_SOURCE, "app.py": "VALUE = 1\n"}))
    settings.max_file_bytes = 2 * 1024 * 1024

    # Simulate a cache created by an older ingestion revision: it must not be trusted.
    cache_dir = repo.root.parent
    manifest = cache_dir / "manifest.json"
    stale = json.loads(manifest.read_text(encoding="utf-8"))
    stale.pop("selection_revision")
    stale["files"] = ["app.py"]
    manifest.write_text(json.dumps(stale), encoding="utf-8")
    (repo.root / "Caddyfile").unlink()
    (cache_dir / "static_report.json").write_text(
        json.dumps({"fingerprint": static_checks._fingerprint(), "findings": [],
                    "scanners_ran": [], "scanners_skipped": []}),
        encoding="utf-8",
    )
    with pytest.raises(FileNotFoundError, match="outdated ingestion"):
        get_repo(repo.repo_id)

    refreshed = ingest_zip(data)
    assert refreshed.repo_id == repo.repo_id
    assert refreshed.cache_hit is False
    assert "Caddyfile" in refreshed.files
    assert json.loads(manifest.read_text(encoding="utf-8"))["selection_revision"] == (
        loader.SELECTION_REVISION
    )
    assert static_checks.read_cached_report(refreshed) is None


WINDOW_TERMS = {"service", "key", "route", "exceptions"}
OVERSIZED_SOURCE = (
    "# service key route exceptions\n"
    + "service key route exceptions "
    + "x" * 900
    + "\n"
)
VALID_SOURCE = (
    "# service key route exceptions\n"
    'API_KEY = "do-not-leak-this-key"\n'
)
SECOND_SOURCE = (
    "# service key route exceptions\n"
    "EXCEPTION = True\n"
)
VALID_CHUNK = (
    "b_valid.py:1-2\n"
    "# service key route exceptions\n"
    "[REDACTED SECRET LINE]"
)
SECOND_CHUNK = (
    "c_second.py:1-2\n"
    "# service key route exceptions\n"
    "EXCEPTION = True"
)


def _window_repo(tmp_path: Path, files: dict[str, str]) -> IngestedRepo:
    root = tmp_path / "repo"
    root.mkdir(exist_ok=True)
    for relative, content in files.items():
        target = (root / relative).resolve()
        assert target.is_relative_to(root.resolve())
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return IngestedRepo("repo-id", "sha", root, tuple(files), (), False)


def test_query_windows_skips_oversized_candidate_for_later_redacted_evidence(
    tmp_path: Path,
) -> None:
    repo = _window_repo(
        tmp_path,
        {
            "a_long.py": OVERSIZED_SOURCE,
            "b_valid.py": VALID_SOURCE,
            "c_second.py": SECOND_SOURCE,
        },
    )
    report = StaticReport(
        [], [], [], SecretRedactor(secret_lines={"b_valid.py": {2}})
    )

    result = _query_windows(repo, report, WINDOW_TERMS, set(), budget=200, per_file=180)

    assert "a_long.py" not in result
    assert "do-not-leak-this-key" not in result
    assert "[REDACTED SECRET LINE]" in result
    assert result == VALID_CHUNK + "\n\n" + SECOND_CHUNK
    assert len(result) <= 200


def test_query_windows_keeps_fitting_excerpt_in_high_ranked_file(tmp_path: Path) -> None:
    repo = _window_repo(
        tmp_path,
        {
            "a_long.py": OVERSIZED_SOURCE + "\n" * 6 + "# service key route exceptions\n",
            "b_valid.py": VALID_SOURCE,
        },
    )
    report = StaticReport(
        [], [], [], SecretRedactor(secret_lines={"b_valid.py": {2}})
    )

    result = _query_windows(repo, report, WINDOW_TERMS, set(), budget=200, per_file=180)

    short_chunk = "a_long.py:7-9\n\n\n# service key route exceptions"
    assert short_chunk in result
    assert VALID_CHUNK in result
    assert "x" * 900 not in result
    assert result == short_chunk + "\n\n" + VALID_CHUNK
    assert len(result) <= 200


def test_query_windows_budget_counts_separators(tmp_path: Path) -> None:
    repo = _window_repo(
        tmp_path,
        {
            "a_long.py": OVERSIZED_SOURCE,
            "b_valid.py": VALID_SOURCE,
            "c_second.py": SECOND_SOURCE,
        },
    )
    report = StaticReport(
        [], [], [], SecretRedactor(secret_lines={"b_valid.py": {2}})
    )
    # Both chunks fit without a separator, but not with "\n\n" between them.
    budget = len(VALID_CHUNK) + len(SECOND_CHUNK) + 1

    result = _query_windows(repo, report, WINDOW_TERMS, set(), budget=budget, per_file=180)

    assert result == VALID_CHUNK
    assert SECOND_CHUNK not in result
    assert len(result) <= budget


def test_query_windows_read_limit_counts_bytes(tmp_path: Path, monkeypatch) -> None:
    from app.agents import team

    monkeypatch.setattr(team, "_QUERY_WINDOW_FILE_BYTES", 4_000_000)
    root = tmp_path / "repo"
    root.mkdir()
    huge = b"# service key route exceptions\n" + "é".encode() * 2_000_000
    for name in ("a_huge.py", "b_huge.py", "c_huge.py"):
        (root / name).write_bytes(huge)
    (root / "d_later.py").write_text(VALID_SOURCE, encoding="utf-8")
    outside = tmp_path / "outside.py"
    outside.write_text(VALID_SOURCE, encoding="utf-8")
    repo = IngestedRepo(
        "repo-id",
        "sha",
        root,
        ("a_huge.py", "b_huge.py", "c_huge.py", "d_later.py", "../outside.py"),
        (),
        False,
    )
    reads: dict[str, int] = {}
    calls: list[tuple[str, str, int]] = []
    real_open = Path.open

    def tracking_open(self: Path, mode="r", *args, **kwargs):
        handle = real_open(self, mode, *args, **kwargs)
        if self.parent == root:
            key = self.name
        elif self == outside:
            key = "../outside.py"
        else:
            return handle

        class Tracked:
            def read(inner, size=-1):
                data = handle.read(size)
                reads[key] = reads.get(key, 0) + len(data)
                calls.append((key, mode, size))
                return data

            def __enter__(inner):
                handle.__enter__()
                return inner

            def __exit__(inner, *exc):
                return handle.__exit__(*exc)

        return Tracked()

    monkeypatch.setattr(Path, "open", tracking_open)

    result = _query_windows(
        repo, StaticReport([], [], [], SecretRedactor()), WINDOW_TERMS, set()
    )

    assert calls and all(mode == "rb" and 0 < size <= 4_000_000 for _, mode, size in calls)
    assert reads == {
        "a_huge.py": 4_000_000,
        "b_huge.py": 4_000_000,
        "c_huge.py": 2_000_000,
    }
    assert "d_later.py" not in result
    assert "outside.py" not in result
    assert len(result) <= 4200
