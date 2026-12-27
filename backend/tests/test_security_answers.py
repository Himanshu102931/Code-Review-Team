"""Security answers must account for scanner warnings and context citations."""

from __future__ import annotations

import pytest
from conftest import FakeAgent, FakePlan, build_zip, parse_sse
from fastapi.testclient import TestClient

from app import store
from app.agents.router import RouteResult
from app.agents.team import AnalysisResult, _supported_findings
from app.auth import issue_key
from app.repo.loader import ingest_zip
from app.repo.static_checks import SecretRedactor, StaticReport
from app.schemas import Finding, ReviewMode, Severity

pytestmark = pytest.mark.usefixtures("isolated_settings")

APP_SOURCE = """import sqlite3
import subprocess

def run(value, conn):
    prefix = "context-before"
    subprocess.run(value, shell=True)
    conn.execute("SELECT 1")
    suffix = "context-after"
"""

WORKER_SOURCE = """def run(user_input):
    eval(user_input)
"""

FIXTURE_SOURCE = """import os

def bad(value):
    os.system(value)
"""


def _lines(source: str, start: int, end: int) -> str:
    return "\n".join(source.splitlines()[start - 1 : end])


def _finding(
    file: str,
    line_start: int,
    rule: str,
    *,
    category: str = "security",
    severity: Severity = Severity.HIGH,
    explanation: str | None = None,
    evidence_snippet: str = "example",
    line_end: int | None = None,
) -> Finding:
    return Finding(
        rule=rule,
        file=file,
        line_start=line_start,
        line_end=line_end if line_end is not None else line_start,
        evidence_snippet=evidence_snippet,
        severity=severity,
        explanation=explanation or f"{rule}: concrete security warning.",
        category=category,
    )


def _install_fake_team(monkeypatch: pytest.MonkeyPatch) -> dict:
    state: dict = {
        "prompts": [],
        "answer": "fake specialist answer",
        "findings": [],
        "dismissed": [],
        "failure": None,
        "route_mode": ReviewMode.SECURITY,
    }

    def team_factory(output_type, auth, role, instructions):
        def build():
            payload = {"answer": state["answer"], "findings": list(state["findings"])}
            if state["dismissed"]:
                payload["dismissed"] = state["dismissed"]
            return AnalysisResult(**payload)

        return FakeAgent(build, state), FakePlan()

    def router_factory(output_type, auth, role, instructions):
        def build():
            return RouteResult(mode=state["route_mode"])

        return FakeAgent(build, state), FakePlan()

    monkeypatch.setattr("app.agents.team.make_agent", team_factory)
    monkeypatch.setattr("app.agents.router.make_agent", router_factory)
    monkeypatch.setattr("app.main.resolve_model_plan", lambda auth, role: FakePlan())
    monkeypatch.setattr("app.agents.team.search_repo", lambda repo, query: ([], False))
    return state


def _report(
    findings: list[Finding],
    *,
    redactor: SecretRedactor | None = None,
    skipped: list[str] | None = None,
) -> StaticReport:
    return StaticReport(
        findings,
        ["gitleaks", "bandit"],
        skipped or [],
        redactor or SecretRedactor(),
    )


def _ask_security(
    client: TestClient,
    raw_key: str,
    repo_id: str,
    *,
    include_tests: bool = False,
) -> dict:
    with client.stream(
        "POST",
        "/v1/agent/ask",
        headers={"X-API-Key": raw_key},
        json={
            "repo_id": repo_id,
            "query": "Review security issues",
            "mode": "security",
            "include_tests": include_tests,
        },
        timeout=30,
    ) as response:
        assert response.status_code == 200, response.read()
        events = parse_sse(response.iter_lines())
    results = [data for event, data in events if event == "result"]
    assert results, events
    return results[-1]


def test_security_answer_discloses_unresolved_warning_and_persists(monkeypatch):
    from app.main import app

    state = _install_fake_team(monkeypatch)
    state["answer"] = "The repository is secure and Bandit B602 is a false positive."
    warning = _finding(
        "app.py",
        6,
        "Bandit B602",
        explanation="Bandit B602: subprocess call with shell=True identified.",
        evidence_snippet=_lines(APP_SOURCE, 5, 7),
    )
    report = _report([warning], skipped=["semgrep: unavailable"])
    monkeypatch.setattr("app.agents.team.run_static_checks", lambda repo: report)
    repo = ingest_zip(build_zip({"app.py": APP_SOURCE}))
    key_id, raw_key = issue_key("security-unresolved")
    store.record_repo_owner(repo.repo_id, key_id)

    with TestClient(app) as client:
        result = _ask_security(client, raw_key, repo.repo_id)
        assert result["mode"] == "security"
        assert result["findings"] == []
        answer = result["answer"]
        assert answer.startswith("No confirmed security risks were identified.")
        assert "Unresolved scanner warnings:" in answer
        assert "`app.py:6`" in answer and "Bandit B602" in answer
        assert "Skipped checks:" in answer and "semgrep: unavailable" in answer
        assert "repository is secure" not in answer.lower()
        assert "false positive" not in answer

        saved = client.get(
            f"/v1/sessions/{result['session_id']}/messages",
            headers={"X-API-Key": raw_key},
        ).json()["messages"]
        assert saved[-1]["role"] == "assistant"
        assert saved[-1]["content"] == answer
        assert saved[-1]["findings"] == result["findings"]


def test_supported_findings_accepts_context_quote_and_rejects_invalid_citations():
    repo = ingest_zip(build_zip({"app.py": APP_SOURCE}))
    report = _report([])
    context_quote = _lines(APP_SOURCE, 5, 7)
    finding = _finding("app.py", 6, "Bandit B602", evidence_snippet=context_quote)

    accepted = _supported_findings(repo, report, [finding], ReviewMode.SECURITY)
    assert [(item.file, item.line_start, item.line_end) for item in accepted] == [
        ("app.py", 6, 6)
    ]
    assert accepted[0].evidence_snippet == "    subprocess.run(value, shell=True)"

    neighbor_only = [
        finding.model_copy(update={"evidence_snippet": _lines(APP_SOURCE, 5, 5)}),
        finding.model_copy(update={"evidence_snippet": _lines(APP_SOURCE, 7, 7)}),
        finding.model_copy(update={"evidence_snippet": _lines(APP_SOURCE, 4, 8)}),
    ]
    fabricated = finding.model_copy(
        update={"evidence_snippet": context_quote.replace("shell=True", "shell=False")}
    )
    wrong_files = [
        finding.model_copy(update={"file": "other.py"}),
        finding.model_copy(update={"file": "../app.py"}),
    ]
    invalid_ranges = [
        finding.model_copy(update={"line_end": 5}),
        finding.model_copy(update={"line_end": 99}),
        finding.model_copy(update={"line_start": 0}),
    ]
    for rejected in [*neighbor_only, fabricated, *wrong_files, *invalid_ranges]:
        assert _supported_findings(repo, report, [rejected], ReviewMode.SECURITY) == []


def test_supported_findings_accepts_context_around_redacted_secret_line():
    source = "before = 1\nAPI_KEY = 'secret-value-12345'\nafter = 2\n"
    repo = ingest_zip(build_zip({"config.py": source}))
    report = _report([], redactor=SecretRedactor(secret_lines={"config.py": {2}}))
    finding = _finding(
        "config.py",
        2,
        "gitleaks:generic-api-key",
        category="secret",
        severity=Severity.MEDIUM,
        evidence_snippet="before = 1\n[REDACTED SECRET LINE]\nafter = 2",
    )
    accepted = _supported_findings(repo, report, [finding], ReviewMode.SECURITY)
    assert len(accepted) == 1
    assert "secret-value-12345" not in accepted[0].evidence_snippet
    assert accepted[0].evidence_snippet == "[REDACTED SECRET LINE]"


def test_security_answer_orders_confirmed_dismissed_unresolved_and_skipped(monkeypatch):
    from app.main import app

    state = _install_fake_team(monkeypatch)
    findings = [
        _finding(
            "app.py",
            6,
            "Bandit B602",
            explanation="Bandit B602: subprocess call with shell=True identified.",
            evidence_snippet=_lines(APP_SOURCE, 5, 7),
        ),
        _finding(
            "app.py",
            7,
            "Bandit B608",
            explanation="Bandit B608: possible SQL injection.",
            evidence_snippet=_lines(APP_SOURCE, 6, 8),
        ),
        _finding(
            "worker.py",
            2,
            "Bandit B307",
            explanation="Bandit B307: use of eval may allow code execution.",
            evidence_snippet=_lines(WORKER_SOURCE, 1, 2),
        ),
    ]
    report = _report(findings, skipped=["semgrep: unavailable"])
    monkeypatch.setattr("app.agents.team.run_static_checks", lambda repo: report)
    state["findings"] = [
        _finding(
            "app.py",
            6,
            "Bandit B602",
            explanation=(
                "Calls subprocess.run with shell=True on the untrusted value argument, "
                "enabling arbitrary command execution."
            ),
            evidence_snippet=_lines(APP_SOURCE, 5, 7),
        )
    ]
    state["dismissed"] = [
        {
            "file": "app.py",
            "line_start": 7,
            "line_end": 7,
            "rule": "Bandit B608",
            "evidence_snippet": _lines(APP_SOURCE, 6, 8),
            "reason": "The query is the fixed literal 'SELECT 1' with no value interpolation.",
        }
    ]
    repo = ingest_zip(
        build_zip({"app.py": APP_SOURCE, "worker.py": WORKER_SOURCE})
    )
    key_id, raw_key = issue_key("security-ordered")
    store.record_repo_owner(repo.repo_id, key_id)

    with TestClient(app) as client:
        result = _ask_security(client, raw_key, repo.repo_id)
        answer = result["answer"]
        assert "Confirmed risks:" in answer
        assert "Unresolved scanner warnings:" in answer
        assert "Dismissed scanner warnings:" in answer
        assert "Skipped checks:" in answer
        assert (
            answer.index("Confirmed risks:")
            < answer.index("Dismissed scanner warnings:")
            < answer.index("Unresolved scanner warnings:")
            < answer.index("Skipped checks:")
        )
        confirmed = answer.split("Confirmed risks:", 1)[1].split(
            "Dismissed scanner warnings:", 1
        )[0]
        assert "`app.py:6`" in confirmed and "Bandit B602" in confirmed
        assert "subprocess.run" in confirmed and "shell=True" in confirmed
        assert "arbitrary command execution" in confirmed
        dismissed = answer.split("Dismissed scanner warnings:", 1)[1].split(
            "Unresolved scanner warnings:", 1
        )[0]
        assert "`app.py:7`" in dismissed and "Bandit B608" in dismissed
        assert "fixed literal 'SELECT 1'" in dismissed
        unresolved = answer.split("Unresolved scanner warnings:", 1)[1].split(
            "Skipped checks:", 1
        )[0]
        assert "`worker.py:2`" in unresolved and "Bandit B307" in unresolved
        assert "Bandit B608" not in unresolved
        assert "Bandit B602" not in unresolved
        assert "semgrep: unavailable" in answer
        assert "repository is secure" not in answer.lower()
        assert [(item["file"], item["line_start"]) for item in result["findings"]] == [
            ("app.py", 6)
        ]

        saved = client.get(
            f"/v1/sessions/{result['session_id']}/messages",
            headers={"X-API-Key": raw_key},
        ).json()["messages"]
        assert saved[-1]["content"] == answer
        assert saved[-1]["findings"] == result["findings"]


def test_invalid_dismissal_leaves_warning_unresolved(monkeypatch):
    from app.main import app

    state = _install_fake_team(monkeypatch)
    warning = _finding(
        "app.py",
        6,
        "Bandit B602",
        explanation="Bandit B602: subprocess call with shell=True identified.",
        evidence_snippet=_lines(APP_SOURCE, 5, 7),
    )
    report = _report([warning])
    monkeypatch.setattr("app.agents.team.run_static_checks", lambda repo: report)
    state["dismissed"] = [
        {
            "file": "app.py",
            "line_start": 6,
            "line_end": 6,
            "rule": "Bandit B602",
            "evidence_snippet": _lines(APP_SOURCE, 5, 5),
            "reason": "The neighbor line suggests this is safe.",
        }
    ]
    repo = ingest_zip(build_zip({"app.py": APP_SOURCE}))
    key_id, raw_key = issue_key("security-invalid-dismissal")
    store.record_repo_owner(repo.repo_id, key_id)

    with TestClient(app) as client:
        result = _ask_security(client, raw_key, repo.repo_id)
        answer = result["answer"]
        assert "Dismissed scanner warnings:" not in answer
        assert "Unresolved scanner warnings:" in answer
        assert "`app.py:6`" in answer and "Bandit B602" in answer


def test_notes_fixtures_show_tests_and_secret_handling(monkeypatch):
    from app.main import app

    state = _install_fake_team(monkeypatch)
    production_warning = _finding(
        "app.py",
        6,
        "Bandit B602",
        explanation="Bandit B602: subprocess call with shell=True identified.",
        evidence_snippet=_lines(APP_SOURCE, 5, 7),
    )
    routine_note = _finding(
        "app.py",
        6,
        "Bandit B603",
        category="note",
        severity=Severity.INFO,
        explanation="Bandit B603: subprocess call - check for untrusted input.",
    )
    fixture_warning = _finding(
        "fixtures/helper.py",
        4,
        "Bandit B602",
        explanation="Bandit B602: fixture shell call.",
        evidence_snippet=_lines(FIXTURE_SOURCE, 3, 4),
    )
    fixture_generic_secret = _finding(
        "fixtures/helper.py",
        1,
        "gitleaks:generic-api-key",
        category="secret",
        severity=Severity.MEDIUM,
        explanation="Secret candidate (generic-api-key).",
    )
    production_secret = _finding(
        "config.py",
        1,
        "gitleaks:aws-access-token",
        category="secret",
        severity=Severity.CRITICAL,
        explanation="Potential secret super-secret-value detected.",
    )
    redactor = SecretRedactor(secrets={"super-secret-value"})
    report = _report(
        [
            production_warning,
            routine_note,
            fixture_warning,
            fixture_generic_secret,
            production_secret,
        ],
        redactor=redactor,
    )
    monkeypatch.setattr("app.agents.team.run_static_checks", lambda repo: report)
    state["findings"] = [
        _finding(
            "fixtures/helper.py",
            4,
            "Bandit B602",
            explanation="Calls os.system on value, allowing arbitrary command execution.",
            evidence_snippet="    os.system(value)",
        )
    ]
    repo = ingest_zip(
        build_zip(
            {
                "app.py": APP_SOURCE,
                "config.py": "API_KEY = 'super-secret-value'\n",
                "fixtures/helper.py": FIXTURE_SOURCE,
            }
        )
    )
    key_id, raw_key = issue_key("security-fixtures")
    store.record_repo_owner(repo.repo_id, key_id)

    with TestClient(app) as client:
        hidden = _ask_security(client, raw_key, repo.repo_id, include_tests=False)
        hidden_answer = hidden["answer"]
        assert hidden["findings"] == []
        assert "Confirmed risks:" not in hidden_answer
        assert "Bandit B603" not in hidden_answer
        assert "fixtures/helper.py" not in hidden_answer
        assert "Secret candidate" not in hidden_answer
        assert "`app.py:6`" in hidden_answer and "Bandit B602" in hidden_answer
        assert "`config.py:1`" in hidden_answer and "gitleaks:aws-access-token" in hidden_answer
        assert "super-secret-value" not in hidden_answer
        assert "[REDACTED]" in hidden_answer

        shown = _ask_security(client, raw_key, repo.repo_id, include_tests=True)
        shown_answer = shown["answer"]
        assert shown_answer.startswith("Confirmed risks:")
        assert [(item["file"], item["line_start"]) for item in shown["findings"]] == [
            ("fixtures/helper.py", 4)
        ]
        assert "Bandit B603" not in shown_answer
        assert "fixtures/helper.py:4" in shown_answer
        assert "fixtures/helper.py:1" in shown_answer
        assert "super-secret-value" not in shown_answer
        assert "repository is secure" not in shown_answer.lower()


SAME_LINE_WARNINGS = [
    _finding(
        "app.py",
        6,
        "Bandit B602",
        explanation="Bandit B602: subprocess call with shell=True identified.",
    ),
    _finding(
        "app.py",
        6,
        "Bandit B608",
        explanation="Bandit B608: possible SQL injection.",
    ),
]

SPANNING_WARNINGS = [
    _finding(
        "app.py",
        6,
        "Bandit B602",
        explanation="Bandit B602: subprocess call with shell=True identified.",
    ),
    _finding(
        "app.py",
        7,
        "Bandit B608",
        explanation="Bandit B608: possible SQL injection.",
    ),
]


def _run_security_case(
    monkeypatch: pytest.MonkeyPatch,
    label: str,
    warnings: list[Finding],
    *,
    findings: list[Finding] | None = None,
    dismissed: list[dict] | None = None,
) -> dict:
    from app.main import app

    state = _install_fake_team(monkeypatch)
    state["findings"] = list(findings or [])
    state["dismissed"] = list(dismissed or [])
    report = _report(warnings)
    monkeypatch.setattr("app.agents.team.run_static_checks", lambda repo: report)
    repo = ingest_zip(build_zip({"app.py": APP_SOURCE}))
    key_id, raw_key = issue_key(label)
    store.record_repo_owner(repo.repo_id, key_id)
    with TestClient(app) as client:
        return _ask_security(client, raw_key, repo.repo_id)


def _ordered(items: list, reverse: bool) -> list:
    return list(reversed(items)) if reverse else list(items)


def _unresolved_section(answer: str) -> str:
    assert "Unresolved scanner warnings:" in answer
    return answer.split("Unresolved scanner warnings:", 1)[1].split("Skipped checks:", 1)[0]


def _confirmed_section(answer: str) -> str:
    assert "Confirmed risks:" in answer
    return answer.split("Confirmed risks:", 1)[1].split(
        "Dismissed scanner warnings:", 1
    )[0].split("Unresolved scanner warnings:", 1)[0]


def _dismissed_section(answer: str) -> str:
    assert "Dismissed scanner warnings:" in answer
    return answer.split("Dismissed scanner warnings:", 1)[1].split(
        "Unresolved scanner warnings:", 1
    )[0]


@pytest.mark.parametrize("reverse", [False, True])
def test_omitted_rule_confirmation_is_ambiguous_for_two_rules_on_same_line(
    monkeypatch, reverse
):
    finding = _finding(
        "app.py",
        6,
        "",
        explanation=(
            "Calls subprocess.run with shell=True on the untrusted value argument, "
            "enabling arbitrary command execution."
        ),
        evidence_snippet=_lines(APP_SOURCE, 5, 7),
    )
    result = _run_security_case(
        monkeypatch,
        f"same-line-confirm-{reverse}",
        _ordered(SAME_LINE_WARNINGS, reverse),
        findings=[finding],
    )
    answer = result["answer"]
    assert "arbitrary command execution" in _confirmed_section(answer)
    unresolved = _unresolved_section(answer)
    assert "Bandit B602" in unresolved
    assert "Bandit B608" in unresolved
    assert [(item["file"], item["line_start"]) for item in result["findings"]] == [
        ("app.py", 6)
    ]


@pytest.mark.parametrize("reverse", [False, True])
def test_omitted_rule_dismissal_is_ambiguous_for_two_rules_on_same_line(
    monkeypatch, reverse
):
    dismissal = {
        "file": "app.py",
        "line_start": 6,
        "line_end": 6,
        "rule": "",
        "evidence_snippet": _lines(APP_SOURCE, 5, 7),
        "reason": "The call uses a fixed literal argument.",
    }
    result = _run_security_case(
        monkeypatch,
        f"same-line-dismiss-{reverse}",
        _ordered(SAME_LINE_WARNINGS, reverse),
        dismissed=[dismissal],
    )
    answer = result["answer"]
    assert "Dismissed scanner warnings:" not in answer
    unresolved = _unresolved_section(answer)
    assert "Bandit B602" in unresolved
    assert "Bandit B608" in unresolved


@pytest.mark.parametrize("reverse", [False, True])
def test_explicit_rule_confirmation_accounts_for_only_one_warning(monkeypatch, reverse):
    finding = _finding(
        "app.py",
        6,
        "B602",
        explanation=(
            "Calls subprocess.run with shell=True on the untrusted value argument, "
            "enabling arbitrary command execution."
        ),
        evidence_snippet=_lines(APP_SOURCE, 5, 7),
    )
    result = _run_security_case(
        monkeypatch,
        f"same-line-explicit-confirm-{reverse}",
        _ordered(SAME_LINE_WARNINGS, reverse),
        findings=[finding],
    )
    answer = result["answer"]
    assert "arbitrary command execution" in _confirmed_section(answer)
    unresolved = _unresolved_section(answer)
    assert "Bandit B608" in unresolved
    assert "Bandit B602" not in unresolved


@pytest.mark.parametrize("reverse", [False, True])
def test_explicit_rule_dismissal_accounts_for_only_one_warning(monkeypatch, reverse):
    dismissal = {
        "file": "app.py",
        "line_start": 6,
        "line_end": 6,
        "rule": "B608",
        "evidence_snippet": _lines(APP_SOURCE, 5, 7),
        "reason": "The query is the fixed literal 'SELECT 1' with no interpolation.",
    }
    result = _run_security_case(
        monkeypatch,
        f"same-line-explicit-dismiss-{reverse}",
        _ordered(SAME_LINE_WARNINGS, reverse),
        dismissed=[dismissal],
    )
    answer = result["answer"]
    dismissed = _dismissed_section(answer)
    assert "Bandit B608" in dismissed
    assert "fixed literal 'SELECT 1'" in dismissed
    unresolved = _unresolved_section(answer)
    assert "Bandit B602" in unresolved
    assert "Bandit B608" not in unresolved


@pytest.mark.parametrize("reverse", [False, True])
def test_spanning_citation_with_omitted_rule_confirm_is_ambiguous(monkeypatch, reverse):
    finding = _finding(
        "app.py",
        6,
        "",
        line_end=7,
        explanation=(
            "Calls subprocess.run with shell=True and executes a SQL statement, "
            "enabling arbitrary command execution."
        ),
        evidence_snippet=_lines(APP_SOURCE, 5, 8),
    )
    result = _run_security_case(
        monkeypatch,
        f"spanning-confirm-{reverse}",
        _ordered(SPANNING_WARNINGS, reverse),
        findings=[finding],
    )
    answer = result["answer"]
    assert "arbitrary command execution" in _confirmed_section(answer)
    unresolved = _unresolved_section(answer)
    assert "Bandit B602" in unresolved
    assert "Bandit B608" in unresolved


@pytest.mark.parametrize("reverse", [False, True])
def test_spanning_citation_with_omitted_rule_dismissal_is_ambiguous(monkeypatch, reverse):
    dismissal = {
        "file": "app.py",
        "line_start": 6,
        "line_end": 7,
        "rule": "",
        "evidence_snippet": _lines(APP_SOURCE, 5, 8),
        "reason": "Both statements use fixed literals with no untrusted input.",
    }
    result = _run_security_case(
        monkeypatch,
        f"spanning-dismiss-{reverse}",
        _ordered(SPANNING_WARNINGS, reverse),
        dismissed=[dismissal],
    )
    answer = result["answer"]
    assert "Dismissed scanner warnings:" not in answer
    unresolved = _unresolved_section(answer)
    assert "Bandit B602" in unresolved
    assert "Bandit B608" in unresolved


@pytest.mark.parametrize("reverse", [False, True])
def test_spanning_citation_with_explicit_rule_accounts_for_one_warning(monkeypatch, reverse):
    dismissal = {
        "file": "app.py",
        "line_start": 6,
        "line_end": 7,
        "rule": "Bandit B602",
        "evidence_snippet": _lines(APP_SOURCE, 5, 8),
        "reason": "The subprocess call runs a fixed command with no untrusted input.",
    }
    result = _run_security_case(
        monkeypatch,
        f"spanning-explicit-dismiss-{reverse}",
        _ordered(SPANNING_WARNINGS, reverse),
        dismissed=[dismissal],
    )
    answer = result["answer"]
    dismissed = _dismissed_section(answer)
    assert "Bandit B602" in dismissed
    assert "fixed command" in dismissed
    unresolved = _unresolved_section(answer)
    assert "Bandit B608" in unresolved
    assert "Bandit B602" not in unresolved
