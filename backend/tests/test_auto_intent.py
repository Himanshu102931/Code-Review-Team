"""Auto classification keeps factual questions on the direct-answer path."""

import pytest
from conftest import build_zip, parse_sse
from fastapi.testclient import TestClient

from app import store
from app.agents.prompts import ROUTER_PROMPT
from app.agents.team import _factual_question
from app.auth import verify_and_record
from app.main import app
from app.repo.loader import ingest_zip
from app.repo.static_checks import Finding, SecretRedactor, Severity, StaticReport
from app.schemas import ReviewMode

pytestmark = pytest.mark.usefixtures("isolated_settings")

FACTUAL_ROUTE_QUESTION = "Which routes require a service API key, and are there any exceptions?"
PARAPHRASED_ROUTE_QUESTION = "What endpoints need an API key, and are any routes public?"
SECURITY_REVIEW_REQUEST = "Review security issues in authentication."

ROUTE_ANSWER = (
    "`/api/ingest` and `/api/query` require a service API key in `X-API-Key`; "
    "`/api/status` is public. A `class-agent:` key can call only `/api/query`."
)
ROUTES_SOURCE = '''"""Service routing and API-key enforcement."""

PUBLIC_ROUTES = frozenset({"/api/status"})

ROUTES = {
    "/api/ingest": True,
    "/api/query": True,
    "/api/status": False,
}


def authenticate(x_api_key: str | None) -> str:
    if x_api_key is None:
        raise HTTPException(status_code=401, detail="Missing service API key")
    return x_api_key
'''
README_SOURCE = """# Widget Service

`/api/ingest` and `/api/query` require a service API key; `/api/status` is public.
A `class-agent:` key grants access only to `/api/query`.
"""


def _seed(issued_key: str) -> str:
    key_id = verify_and_record(issued_key, "/test")
    repo = ingest_zip(build_zip({"README.md": README_SOURCE, "routes.py": ROUTES_SOURCE}))
    store.record_repo_owner(repo.repo_id, key_id)
    return repo.repo_id


def _warning_report() -> StaticReport:
    warning = Finding(
        rule="service-key-check",
        file="routes.py",
        line_start=13,
        line_end=13,
        evidence_snippet=ROUTES_SOURCE.splitlines()[12],
        severity=Severity.MEDIUM,
        explanation="Service API key check deserves review.",
        category="security",
    )
    return StaticReport([warning], ["gitleaks"], [], SecretRedactor())


def _track_instructions(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """Record the system instructions handed to each agent factory."""
    from app.agents import router as router_module
    from app.agents import team as team_module

    recorded: list[tuple[str, str]] = []
    team_factory = team_module.make_agent
    router_factory = router_module.make_agent

    def tracked_team(output_type, auth, role, instructions):
        recorded.append((role, instructions))
        return team_factory(output_type, auth, role, instructions)

    def tracked_router(output_type, auth, role, instructions):
        recorded.append(("router", instructions))
        return router_factory(output_type, auth, role, instructions)

    monkeypatch.setattr(team_module, "make_agent", tracked_team)
    monkeypatch.setattr(router_module, "make_agent", tracked_router)
    return recorded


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


@pytest.mark.parametrize(
    "question", [FACTUAL_ROUTE_QUESTION, PARAPHRASED_ROUTE_QUESTION]
)
def test_auto_factual_route_question_uses_scanned_evidence(
    quiet_review, issued_key, monkeypatch, question
) -> None:
    # Mocked classification reproduces the live misrouting to `security`; this verifies
    # downstream guard, evidence and answer behavior, not the real router's prediction.
    quiet_review.state["route_mode"] = ReviewMode.SECURITY
    quiet_review.state["answer"] = ROUTE_ANSWER
    instructions = _track_instructions(monkeypatch)
    monkeypatch.setattr("app.agents.team.run_static_checks", lambda repo: _warning_report())
    repo_id = _seed(issued_key)

    with TestClient(app) as client:
        result = _ask(client, issued_key, {"repo_id": repo_id, "query": question})

    assert result["answer"] == ROUTE_ANSWER
    assert "Confirmed risks:" not in result["answer"]
    assert "Unresolved scanner warnings:" not in result["answer"]
    assert len(quiet_review.state["prompts"]) == 2
    assert [role for role, _ in instructions] == ["router", "analysis"]
    assert "Use `security` only" in instructions[0][1]
    assert "Address the latest question directly." in instructions[1][1]
    assert "Return a finding only when its exact" not in instructions[1][1]
    specialist = quiet_review.state["prompts"][1]
    assert "/api/ingest" in specialist and "/api/status" in specialist
    assert "def authenticate(x_api_key: str | None)" in specialist


SERVICE_SOURCE = '''"""Service entrypoint."""

from fastapi import Depends, FastAPI

# Padding keeps route declarations beyond the short head excerpt.
# service routing and request handling details live in this module.
# ---------------------------------------------------------------------
# ---------------------------------------------------------------------
# ---------------------------------------------------------------------
app = FastAPI()


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/ingest", dependencies=[Depends(authenticate)])
def ingest():
    return {"ok": True}


@app.post("/api/query", dependencies=[Depends(authenticate)])
def query():
    return {"ok": True}
'''
SERVICE_AUTH_SOURCE = '''"""Service authentication."""

# Padding keeps the key check beyond the short head excerpt.
# service credentials and key checks live in this module.
# ---------------------------------------------------------------------
# ---------------------------------------------------------------------
# ---------------------------------------------------------------------
def authenticate(x_api_key: str | None, local_ui: bool = False) -> str:
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing service API key")
    if local_ui:
        return "local-ui-key"
    return x_api_key
'''


@pytest.mark.parametrize(
    "question", [FACTUAL_ROUTE_QUESTION, PARAPHRASED_ROUTE_QUESTION]
)
def test_auto_factual_question_surfaces_content_matched_routes_and_exceptions(
    quiet_review, issued_key, monkeypatch, question
) -> None:
    # Mocked classification reproduces the live `security` misrouting; with the
    # normal Auto path (no mode sent), this verifies the downstream guard and that
    # implementation evidence reaches the specialist even when no filename matches.
    quiet_review.state["route_mode"] = ReviewMode.SECURITY
    quiet_review.state["answer"] = ROUTE_ANSWER
    instructions = _track_instructions(monkeypatch)
    monkeypatch.setattr("app.agents.team.run_static_checks", lambda repo: _warning_report())
    key_id = verify_and_record(issued_key, "/test")
    repo = ingest_zip(
        build_zip(
            {
                "README.md": "# Widget Service\n\nRun the service locally.\n",
                "service/a.py": "VALUE = 1\n",
                "service/b.py": "VALUE = 2\n",
                "service/c.py": "VALUE = 3\n",
                "service/server.py": SERVICE_SOURCE,
                "service/auth.py": SERVICE_AUTH_SOURCE,
                "pyproject.toml": '[project]\nname = "widget"\n',
            }
        )
    )
    store.record_repo_owner(repo.repo_id, key_id)

    with TestClient(app) as client:
        result = _ask(client, issued_key, {"repo_id": repo.repo_id, "query": question})

    assert result["answer"] == ROUTE_ANSWER
    assert "Confirmed risks:" not in result["answer"]
    assert len(quiet_review.state["prompts"]) == 2
    assert [role for role, _ in instructions] == ["router", "analysis"]
    specialist = quiet_review.state["prompts"][1]
    assert "/api/ingest" in specialist
    assert "Depends(authenticate)" in specialist
    assert "Missing service API key" in specialist
    assert "if local_ui:" in specialist


def test_auto_explicit_security_review_stays_security(
    quiet_review, issued_key, monkeypatch
) -> None:
    quiet_review.state["route_mode"] = ReviewMode.SECURITY
    quiet_review.state["answer"] = ROUTE_ANSWER
    instructions = _track_instructions(monkeypatch)
    monkeypatch.setattr("app.agents.team.run_static_checks", lambda repo: _warning_report())
    repo_id = _seed(issued_key)

    with TestClient(app) as client:
        result = _ask(
            client, issued_key, {"repo_id": repo_id, "query": SECURITY_REVIEW_REQUEST}
        )

    assert "Unresolved scanner warnings:" in result["answer"]
    assert "routes.py:13" in result["answer"]
    assert ROUTE_ANSWER not in result["answer"]
    assert "Return a finding only when its exact" in instructions[1][1]


@pytest.mark.parametrize(
    ("mode", "question"),
    [
        ("security", FACTUAL_ROUTE_QUESTION),
        ("summary", SECURITY_REVIEW_REQUEST),
    ],
)
def test_explicit_mode_selection_skips_router(
    quiet_review, issued_key, monkeypatch, mode, question
) -> None:
    quiet_review.state["route_mode"] = ReviewMode.SECURITY
    quiet_review.state["answer"] = ROUTE_ANSWER
    instructions = _track_instructions(monkeypatch)
    monkeypatch.setattr("app.agents.team.run_static_checks", lambda repo: _warning_report())
    repo_id = _seed(issued_key)

    with TestClient(app) as client:
        result = _ask(client, issued_key, {"repo_id": repo_id, "query": question, "mode": mode})

    assert len(quiet_review.state["prompts"]) == 1
    assert [role for role, _ in instructions] == ["analysis"]
    if mode == "security":
        assert "Unresolved scanner warnings:" in result["answer"]
        assert ROUTE_ANSWER not in result["answer"]
    else:
        assert result["answer"] == ROUTE_ANSWER
        assert "Confirmed risks:" not in result["answer"]


@pytest.mark.parametrize(
    ("query", "factual"),
    [
        (FACTUAL_ROUTE_QUESTION, True),
        (PARAPHRASED_ROUTE_QUESTION, True),
        ("How does authentication work?", True),
        ("Where is the request body limit configured?", True),
        ("Explain the route authorization flow", True),
        (SECURITY_REVIEW_REQUEST, False),
        ("Audit the API key checks for vulnerabilities", False),
        ("Find security issues in the routes", False),
        ("Which routes have exploitable vulnerabilities?", False),
    ],
)
def test_factual_question_rules(query: str, factual: bool) -> None:
    assert _factual_question(query) is factual
    assert "Use `security` only" in ROUTER_PROMPT
    assert "belong in `summary`" in ROUTER_PROMPT
