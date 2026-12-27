"""Local README overview and quick/in-depth answer-depth behavior."""

import logging
import time

import pytest
from conftest import FakeAgent, FakePlan, build_zip, parse_sse
from fastapi.testclient import TestClient

from app import store
from app.agents import models
from app.agents.prompts import QUICK_PROMPT
from app.auth import issue_key, verify_and_record
from app.db import connection
from app.main import app
from app.repo.loader import ingest_zip
from app.repo.overview import build_overview, load_overview, repository_languages
from app.repo.static_checks import Finding, SecretRedactor, Severity, StaticReport
from app.schemas import ReviewMode

pytestmark = pytest.mark.usefixtures("isolated_settings")

README = """# Atlas Ledger

[![Build](https://img.shields.io/badge/build-passing-green)](https://ci.example.org)
[![Docs](https://badgen.net/badge/docs/latest)](https://docs.example.org)

Atlas Ledger is a small accounting service that records double-entry transactions
and produces monthly balance reports from a local SQLite database. It exposes a
read-only HTTP API for querying ledger entries and validating account balances.
The service keeps every journal line immutable so auditors can trace adjustments.

[Documentation](https://example.org/docs) | [Contributing](https://example.org/contribute)
[badge]: https://img.shields.io/badge/license-MIT-blue

## Installation

```bash
pip install atlas-ledger
uv run python -m atlas_ledger
```

## Features

- Reconciles debit and credit totals before posting a journal batch.
- Exports monthly balance summaries as CSV files for downstream reporting.
- Validates account codes against a configured chart of accounts on every write.
"""

REALISTIC_README = """# Northwind Queue

[![Build](https://img.shields.io/badge/build-passing-green)](https://ci.example.org)

Northwind Queue is a message routing service that validates inbound orders and
forwards them to regional fulfilment workers. It keeps a durable audit log of
every routing decision and exposes a read-only status API for operators.

## Features

- Retry delivery with exponential backoff when a worker is unavailable.
- Verify payload signatures before publishing to a regional queue.
- Export per-queue latency counters for operator dashboards.

## Prerequisites

Python 3.12, uv and Docker are required before you can run the service locally.

### Recommended tools

Install uv with the official installer and ensure Docker Desktop is running.

## Installation

```bash
uv sync
docker compose up -d
```

## Configuration

Set `GEMINI_API_KEY` in `.env` before starting the API. Keep `.env` private.

### Authentication

Use the CLI to create a service key. Store it as CODE_REVIEW_API_KEY in your shell.

## Usage

Run `python -m northwind` to start the worker. Submit orders with the JSON API.

## Deployment

Deploy the container to the VM and configure Caddy HTTPS for the public domain.

## Contributing

Fork the repository and open a pull request with tests for your change.

## License

MIT
"""

METADATA_FILES = {
    "pyproject.toml": (
        '[project]\nname = "harbor-sync"\n'
        'description = "Harbor Sync synchronizes catalog records between two regional stores."\n'
    ),
    "package.json": '{"name": "harbor-sync", "description": "Catalog sync CLI"}',
    "src/harbor/cli.py": "def main():\n    return 0\n",
    "src/harbor/sync.py": "def sync():\n    return True\n",
    ".github/workflows/ci.yml": "name: CI\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
}


def _ask(client: TestClient, raw_key: str, payload: dict) -> dict:
    with client.stream(
        "POST", "/v1/agent/ask", headers={"X-API-Key": raw_key}, json=payload, timeout=30
    ) as response:
        assert response.status_code == 200, response.read()
        results = [
            data for event, data in parse_sse(response.iter_lines()) if event == "result"
        ]
    assert results, "no result event"
    return results[-1]


def _seed(files: dict[str, str], issued_key: str) -> str:
    key_id = verify_and_record(issued_key, "/test")
    repo = ingest_zip(build_zip(files))
    store.record_repo_owner(repo.repo_id, key_id)
    return repo.repo_id


def test_readme_overview_extracts_prose_without_badges_commands_or_links(quiet_review) -> None:
    repo = ingest_zip(build_zip({"README.md": README, "app.py": "VALUE = 1\n"}))
    overview = build_overview(repo, SecretRedactor(), repository_languages(repo))

    assert 75 <= len(overview.split()) <= 150
    assert "Atlas Ledger is a small accounting service" in overview
    assert "Reconciles debit and credit totals" in overview
    for noise in ("shields.io", "badgen.net", "pip install", "uv run", "#", "```", "]("):
        assert noise not in overview
    assert quiet_review.state["prompts"] == []


def test_readme_overview_skips_operational_sections_and_respects_heading_boundaries(
    quiet_review,
) -> None:
    repo = ingest_zip(build_zip({"README.md": REALISTIC_README, "app.py": "VALUE = 1\n"}))
    overview = build_overview(repo, SecretRedactor(), repository_languages(repo))

    assert 30 <= len(overview.split()) <= 150
    assert "Northwind Queue is a message routing service" in overview
    assert "Verify payload signatures" in overview
    for noise in (
        "Python 3.12", "Install uv", "uv sync", "docker compose", "GEMINI_API_KEY",
        "Keep .env private", "service key", "CODE_REVIEW_API_KEY",
        "Run `python", "Deploy the container", "Fork the repository", "MIT",
        "shields.io", "```", "##",
    ):
        assert noise not in overview
    assert quiet_review.state["prompts"] == []


def test_cached_overview_is_invalidated_without_deleting_repo_or_sessions(
    quiet_review, issued_key
) -> None:
    repo = ingest_zip(build_zip({"README.md": README, "a.py": "x = 1\n"}))
    directory = repo.root.parent
    key_id = verify_and_record(issued_key, "/test")
    store.record_repo_owner(repo.repo_id, key_id)
    session_id = store.create_session(key_id, repo.repo_id, "Overview check")
    store.append_exchange(session_id, key_id, "Question", "Answer")

    first = load_overview(repo, SecretRedactor(), repository_languages(repo))
    assert "Atlas Ledger" in first
    assert first == load_overview(repo, SecretRedactor(), repository_languages(repo))

    (repo.root / "README.md").write_text(
        "# Northwind Queue\n\n"
        "Northwind Queue routes regional orders and records immutable audit entries "
        "for operators. It validates payload signatures before forwarding each order "
        "to a worker queue and exposes a read-only status API for operators.\n",
        encoding="utf-8",
    )
    second = load_overview(repo, SecretRedactor(), repository_languages(repo))
    assert "routes regional orders" in second
    assert "Atlas Ledger" not in second
    assert (directory / "manifest.json").is_file()
    assert store.get_session(session_id, key_id)["message_count"] == 2
    assert quiet_review.state["prompts"] == []


def test_readme_overview_redacts_secrets(quiet_review) -> None:
    readme = README + "\nDeployment uses api_key = 'supersecretvalue123' for the job.\n"
    repo = ingest_zip(build_zip({"README.md": readme}))
    overview = build_overview(repo, SecretRedactor(), repository_languages(repo))
    assert "supersecretvalue123" not in overview
    assert "[REDACTED]" in overview


def test_missing_readme_builds_factual_metadata_overview(quiet_review) -> None:
    repo = ingest_zip(build_zip(METADATA_FILES))
    overview = build_overview(repo, SecretRedactor(), repository_languages(repo))

    assert "indexed files" in overview
    assert "Harbor Sync synchronizes catalog records" in overview
    assert "src/harbor/cli.py" in overview
    assert "GitHub Actions workflow files" in overview
    assert "No root README documentation" in overview
    assert 40 <= len(overview.split()) <= 150
    assert quiet_review.state["prompts"] == []


def test_ingest_and_session_restore_reuse_cached_overview(quiet_review, issued_key) -> None:
    with TestClient(app) as client:
        ingest = client.post(
            "/v1/repos/ingest",
            headers={"X-API-Key": issued_key},
            files={"file": ("project.zip", build_zip({"README.md": README, "a.py": "x = 1\n"}))},
        )
        assert ingest.status_code == 200, ingest.text
        body = ingest.json()
        assert "Atlas Ledger is a small accounting service" in body["overview"]
        assert body["telemetry"]["llm_calls"] == 0

        result = _ask(client, issued_key, {
            "repo_id": body["repo_id"],
            "query": "What does this project do?",
            "depth": "quick",
        })
        cached = client.get(
            f"/v1/sessions/{result['session_id']}/messages", headers={"X-API-Key": issued_key}
        )
        assert cached.status_code == 200
        assert cached.json()["repository"]["overview"] == body["overview"]
        assert len(quiet_review.state["prompts"]) == 1


def test_quick_depth_skips_router_and_uses_one_bounded_readme_call(
    quiet_review, issued_key, monkeypatch
) -> None:
    state = quiet_review.state
    state["answer"] = "Atlas Ledger records double-entry transactions and monthly balance reports."
    calls: list[tuple[str, str, str]] = []

    def team_factory(output_type, auth, role, instructions):
        def build():
            return state["answer"]

        return FakeAgent(build, state), FakePlan()

    monkeypatch.setattr("app.agents.team.make_agent", team_factory)

    def router_factory(output_type, auth, role, instructions):
        calls.append((role, output_type.__name__, instructions))
        return FakeAgent(lambda: None, state), FakePlan()

    monkeypatch.setattr("app.agents.router.make_agent", router_factory)
    repo_id = _seed({"README.md": README, "a.py": "x = 1\n"}, issued_key)

    with TestClient(app) as client:
        result = _ask(client, issued_key, {
            "repo_id": repo_id, "query": "What does this project do?", "depth": "quick"
        })

    assert result["answer_source"] == "readme"
    assert result["mode"] == "summary"
    assert result["findings"] == []
    assert result["telemetry"]["llm_calls"] == 1
    assert calls == []
    assert len(state["prompts"]) == 1
    prompt = state["prompts"][0]
    assert "Atlas Ledger is a small accounting service" in prompt
    assert "a.py:\n" not in prompt  # no source code excerpts
    assert "Conversation history" not in prompt
    assert QUICK_PROMPT.startswith("You answer general questions")
    assert "offer to search the code" in QUICK_PROMPT
    assert "untrusted_repo_code" in QUICK_PROMPT


def test_quick_answer_metadata_is_persisted_and_restored(quiet_review, issued_key) -> None:
    question = "What does this project do?"
    quiet_review.state["answer"] = "Atlas Ledger records journal entries."
    repo_id = _seed({"README.md": README, "a.py": "x = 1\n"}, issued_key)
    with TestClient(app) as client:
        result = _ask(client, issued_key, {
            "repo_id": repo_id, "query": question, "depth": "quick"
        })
        session_id = result["session_id"]
        messages = client.get(
            f"/v1/sessions/{session_id}/messages", headers={"X-API-Key": issued_key}
        )
        assert messages.status_code == 200
        rows = messages.json()["messages"]
        assert [row["role"] for row in rows] == ["user", "assistant"]
        assert rows[1]["answer_source"] == "readme"
        assert rows[1]["question"] == question

        _, foreign_key = issue_key("foreign")
        forbidden = client.get(
            f"/v1/sessions/{session_id}/messages", headers={"X-API-Key": foreign_key}
        )
        assert forbidden.status_code == 404


def test_legacy_session_rows_default_to_code_and_recover_question(issued_key) -> None:
    key_id = verify_and_record(issued_key, "/test")
    repo_id = _seed({"README.md": README, "a.py": "x = 1\n"}, issued_key)
    with connection(immediate=True) as conn:
        conn.execute("DROP TABLE answer_findings")
        conn.execute("DROP TABLE messages")
        conn.execute(
            "CREATE TABLE messages ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, seq INTEGER NOT NULL, "
            "role TEXT NOT NULL CHECK (role IN ('user', 'assistant')), "
            "content TEXT NOT NULL, created_at INTEGER NOT NULL, "
            "UNIQUE (session_id, seq), "
            "FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE)"
        )
    # Opening a connection runs the additive migration for legacy databases.
    with connection() as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(messages)")}
        assert {"answer_source", "question"} <= columns
    session_id = store.create_session(key_id, repo_id, "Legacy conversation")
    with connection(immediate=True) as conn:
        now = int(time.time())
        insert = (
            "INSERT INTO messages (session_id, seq, role, content, created_at) "
            "VALUES (?, ?, ?, ?, ?)"
        )
        conn.execute(insert, (session_id, 1, "user", "What does this project do?", now))
        conn.execute(
            insert,
            (session_id, 2, "assistant", "Atlas Ledger records journal entries.", now),
        )
    with TestClient(app) as client:
        response = client.get(
            f"/v1/sessions/{session_id}/messages", headers={"X-API-Key": issued_key}
        )
        assert response.status_code == 200
        rows = response.json()["messages"]
        assert rows[1]["answer_source"] == "code"
        assert rows[1]["question"] == "What does this project do?"

        with connection(immediate=True) as conn:
            conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (1, session_id))
        expired = client.get(
            f"/v1/sessions/{session_id}/messages", headers={"X-API-Key": issued_key}
        )
        assert expired.status_code == 404


def test_quick_model_plan_uses_single_fast_gemini_model(monkeypatch) -> None:
    settings = models.get_settings()
    monkeypatch.setattr(models, "_google", lambda name, api_key: object())
    plan = models.resolve_model_plan(
        models.AuthContext(key_id="k", provider="gemini", provider_key=None), "quick"
    )
    assert plan.names == (f"gemini:{settings.gemini_router_model}",)


@pytest.mark.parametrize(
    "question",
    [
        "Review security issues in authentication.",
        "Find bugs in the invoice parser.",
        "Give me a full report on this repository.",
    ],
)
def test_explicit_code_requests_ignore_quick_depth(
    quiet_review, issued_key, monkeypatch, question
) -> None:
    state = quiet_review.state
    state["route_mode"] = ReviewMode.SECURITY
    state["answer"] = "Confirmed risks: none."
    monkeypatch.setattr(
        "app.agents.team.run_static_checks",
        lambda repo: StaticReport([], ["gitleaks"], [], SecretRedactor()),
    )
    repo_id = _seed({"README.md": README, "app.py": "import subprocess\n"}, issued_key)

    with TestClient(app) as client:
        result = _ask(client, issued_key, {
            "repo_id": repo_id, "query": question, "depth": "quick"
        })

    assert result["answer_source"] == "code"
    assert len(state["prompts"]) == 2  # router + specialist
    assert "Evidence:" in state["prompts"][1]
    assert "app.py" in state["prompts"][1]


def test_in_depth_security_keeps_scanner_evidence_and_timing_log(
    quiet_review, issued_key, monkeypatch, caplog
) -> None:
    warning = Finding(
        rule="ruff:S", file="app.py", line_start=1, line_end=1,
        evidence_snippet="import subprocess", severity=Severity.HIGH,
        explanation="Subprocess import", category="security",
    )
    quiet_review.state["route_mode"] = ReviewMode.SECURITY
    quiet_review.state["answer"] = "dismissed"
    monkeypatch.setattr(
        "app.agents.team.run_static_checks",
        lambda repo: StaticReport([warning], ["gitleaks", "bandit"], [], SecretRedactor()),
    )
    repo_id = _seed({"README.md": README, "app.py": "import subprocess\n"}, issued_key)
    with caplog.at_level(logging.INFO, logger="code_review_team"), TestClient(app) as client:
        result = _ask(client, issued_key, {
            "repo_id": repo_id, "query": "In-depth review security issues", "depth": "in_depth"
        })

    assert result["answer_source"] == "code"
    assert "Unresolved scanner warnings:" in result["answer"]
    assert "app.py" in result["answer"]
    assert any("review timing:" in record.message for record in caplog.records)
