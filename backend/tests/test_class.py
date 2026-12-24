import pytest
from conftest import build_zip
from fastapi.testclient import TestClient

from app.auth import issue_key
from app.config import get_settings
from app.repo.loader import ingest_zip

pytestmark = pytest.mark.usefixtures("isolated_settings")


def test_local_browser_requires_explicit_entrypoint(monkeypatch):
    from app.main import app
    from scripts.local_api import create_app

    monkeypatch.setattr(get_settings(), "environment", "development")
    monkeypatch.setattr(app.state, "local_ui_key", None, raising=False)
    headers = {"Origin": "http://localhost:3001", "X-Local-UI": "1"}
    with TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 1234)) as c:
        assert c.get("/v1/sessions", headers=headers).status_code == 401
        create_app()
        assert c.get("/v1/sessions", headers=headers).status_code == 200
        assert c.get("/v1/sessions").status_code == 401
        for extra in ({"Host": "example.org"}, {"X-Forwarded-For": "127.0.0.1"},
                      {"Origin": "https://example.org"}):
            assert c.get("/v1/sessions", headers=headers | extra).status_code == 401
        monkeypatch.setattr(get_settings(), "environment", "production")
        assert c.get("/v1/sessions", headers=headers).status_code == 401


def test_class_review_json_and_scope(quiet_review, monkeypatch):
    from app.main import app
    from app.repo.static_checks import SecretRedactor, StaticReport

    repo = ingest_zip(build_zip({"sample.py": "def answer(): return 42"}))
    monkeypatch.setattr("app.main.ingest_git_url", lambda url: repo)
    report = StaticReport([], ["gitleaks"], [], SecretRedactor(),
                          {"sample.py": [{"name": "answer", "kind": "function", "line": 1}]})
    monkeypatch.setattr("app.main.run_static_checks", lambda repo: report)
    monkeypatch.setattr("app.agents.team.run_static_checks", lambda repo: report)
    _, key = issue_key("class-agent:test")
    body = {
        "repository_url": "https://github.com/example/demo",
        "message": "What does answer return?",
        "mode": "summary",
    }
    path = "/v1/agent/review"
    headers = {"X-API-Key": key}
    with TestClient(app) as c:
        assert c.post(path, json=body).status_code == 401
        assert c.get("/v1/sessions", headers=headers).status_code == 403
        assert c.post(path, json=body | {"message": "   "}, headers=headers).status_code == 422
        response = c.post(path, json=body, headers=headers)
        assert response.status_code == 200
        data = response.json()
        assert data["answer"] == quiet_review.state["answer"]
        assert data["repo_id"] == repo.repo_id and data["findings"] == []
        assert "return 42" in quiet_review.state["prompts"][0]
        assert key not in quiet_review.state["prompts"][0]
        quiet_review.state["failure"] = TimeoutError()
        failed = c.post(path, json=body, headers=headers)
        assert failed.status_code == 504 and key not in failed.text
