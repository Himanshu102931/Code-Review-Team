"""Local README overview and quick/in-depth answer-depth behavior."""

import logging

import pytest
from conftest import FakeAgent, FakePlan, build_zip, parse_sse
from fastapi.testclient import TestClient

from app import store
from app.agents import models
from app.agents.prompts import QUICK_PROMPT
from app.auth import verify_and_record
from app.main import app
from app.repo.loader import ingest_zip
from app.repo.overview import build_overview, repository_languages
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
