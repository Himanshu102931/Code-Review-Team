"""Guest browser identity, ownership isolation and server-provider AI access."""

import hashlib
import json

import pytest
from conftest import build_zip
from fastapi.testclient import TestClient

from app.auth import GUEST_COOKIE, issue_guest_key, issue_key
from app.config import get_settings
from app.db import connection

ORIGIN = "http://localhost:3000"
SERVER_KEY = "synthetic-server-key-for-guest-tests"


@pytest.fixture
def guest_settings(monkeypatch, isolated_settings):
    monkeypatch.setenv("ENABLE_GUEST_ACCESS", "true")
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("CORS_ORIGINS", ORIGIN)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _new_guest(client: TestClient) -> str:
    response = client.post("/v1/guest/session", headers={"Origin": ORIGIN})
    assert response.status_code == 200
    assert response.json() == {"guest": True}
    return client.cookies.get(GUEST_COOKIE)


def _parse_sse(text: str) -> list[tuple[str, dict]]:
    events = []
    event = "message"
    lines = []
    for line in text.splitlines():
        if line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            lines.append(line[5:].strip())
        elif not line and lines:
            events.append((event, json.loads("\n".join(lines))))
            event, lines = "message", []
    if lines:
        events.append((event, json.loads("\n".join(lines))))
    return events


def test_guest_access_disabled_by_default(issued_key):
    from app.main import app

    assert get_settings().enable_guest_access is False
    _, guest_token = issue_guest_key()
    with TestClient(app) as client:
        assert client.post("/v1/guest/session", headers={"Origin": ORIGIN}).status_code == 404
        assert client.get("/v1/sessions").status_code == 401
        client.cookies.set(GUEST_COOKIE, guest_token)
        assert client.get("/v1/sessions").status_code == 401
        assert client.get("/v1/sessions", headers={"X-API-Key": issued_key}).status_code == 200


def test_guest_cookie_is_opaque_httponly_and_reused(guest_settings, monkeypatch):
    from app.main import app

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("CORS_ORIGINS", "https://site.example.org")
    monkeypatch.setenv("GEMINI_API_KEY", SERVER_KEY)
    get_settings.cache_clear()
    origin = "https://site.example.org"
    with TestClient(app, base_url=origin) as client:
        response = client.post("/v1/guest/session", headers={"Origin": origin})
        assert response.status_code == 200
        assert response.json() == {"guest": True}
        cookie = response.headers["set-cookie"]
        token = client.cookies.get(GUEST_COOKIE)
        assert token and "httponly" in cookie.lower() and "secure" in cookie.lower()
        assert "samesite=lax" in cookie.lower()
        assert SERVER_KEY not in response.text and SERVER_KEY not in cookie
        assert token != SERVER_KEY
        with connection() as conn:
            rows = conn.execute(
                "SELECT id, label, key_hash FROM api_keys WHERE label LIKE 'guest:%'"
            ).fetchall()
            assert len(rows) == 1
            assert rows[0]["key_hash"] == hashlib.sha256(token.encode()).hexdigest()
            assert rows[0]["label"] == f"guest:{rows[0]['id']}"
        again = client.post("/v1/guest/session", headers={"Origin": origin})
        assert again.status_code == 200
        assert "set-cookie" not in again.headers
        assert client.cookies.get(GUEST_COOKIE) == token


def test_guest_ingests_and_asks_with_server_provider(guest_settings, quiet_review, monkeypatch):
    from app.main import app

    monkeypatch.setenv("GEMINI_API_KEY", SERVER_KEY)
    get_settings.cache_clear()
    quiet_review.state["answer"] = "Guest answer from the README."
    seen_auth = []
    import app.agents.team as team

    make_agent = team.make_agent

    def capture(output_type, auth, role, instructions):
        seen_auth.append(auth)
        return make_agent(output_type, auth, role, instructions)

    monkeypatch.setattr(team, "make_agent", capture)
    archive = build_zip({
        "README.md": (
            "# Northwind Queue\n\n"
            "Northwind Queue is a message routing service that validates inbound orders "
            "and forwards them to regional fulfilment workers with a durable audit log. "
            "It exposes a read-only status API for operators.\n"
        ),
        "app.py": "VALUE = 1\n",
    })
    with TestClient(app) as client:
        _new_guest(client)
        ingest = client.post(
            "/v1/repos/ingest",
            headers={"Origin": ORIGIN},
            files={"file": ("fixture.zip", archive, "application/zip")},
        )
        assert ingest.status_code == 200
        repo_id = ingest.json()["repo_id"]
        assert "Northwind Queue is a message routing service" in ingest.json()["overview"]
        response = client.post(
            "/v1/agent/ask",
            headers={"Origin": ORIGIN},
            json={"repo_id": repo_id, "query": "What does this project do?", "depth": "quick"},
        )
        assert response.status_code == 200
        events = _parse_sse(response.text)
        result = next(data for event, data in events if event == "result")
        assert "Guest answer from the README." in result["answer"]
        assert result["answer_source"] == "readme"
        assert result["telemetry"]["llm_calls"] >= 1
        assert SERVER_KEY not in response.text
        assert seen_auth and all(auth.guest and auth.provider_key is None for auth in seen_auth)


def test_two_guests_cannot_access_each_others_sessions_or_repos(guest_settings, quiet_review):
    from app.main import app

    archive = build_zip({
        "README.md": "# Demo\n\nA small demonstration repository.\n",
        "a.py": "x = 1\n",
    })
    with TestClient(app) as first, TestClient(app) as second:
        assert _new_guest(first) != _new_guest(second)
        ingest = first.post(
            "/v1/repos/ingest",
            headers={"Origin": ORIGIN},
            files={"file": ("fixture.zip", archive, "application/zip")},
        )
        assert ingest.status_code == 200
        repo_id = ingest.json()["repo_id"]
        created = first.post(
            "/v1/sessions",
            headers={"Origin": ORIGIN},
            json={"repo_id": repo_id, "title": "Private guest conversation"},
        )
        assert created.status_code == 201
        session_id = created.json()["id"]

        assert second.get("/v1/sessions", headers={"Origin": ORIGIN}).json()["sessions"] == []
        assert second.get(
            f"/v1/sessions/{session_id}/messages", headers={"Origin": ORIGIN}
        ).status_code == 404
        assert second.post(
            "/v1/agent/ask",
            headers={"Origin": ORIGIN},
            json={"repo_id": repo_id, "query": "What is this?", "depth": "quick"},
        ).status_code == 404
        assert first.get(
            f"/v1/sessions/{session_id}/messages", headers={"Origin": ORIGIN}
        ).status_code == 200


def test_guest_cannot_use_class_integration_and_class_keys_keep_scope(guest_settings):
    from app.main import app

    _, class_key = issue_key("class-agent:test")
    with TestClient(app) as client:
        _new_guest(client)
        assert client.post(
            "/v1/agent/review",
            headers={"Origin": ORIGIN},
            json={"repository_url": "https://github.com/example/demo", "message": "Summarize"},
        ).status_code == 403
        assert client.get("/v1/sessions", headers={"X-API-Key": class_key}).status_code == 403
        assert client.get(
            "/v1/sessions", headers={"X-API-Key": class_key, "Origin": ORIGIN}
        ).status_code == 403


def test_guest_cross_site_state_changing_requests_rejected(guest_settings):
    from app.main import app

    headers = {"Origin": "https://evil.example"}
    with TestClient(app) as client:
        _new_guest(client)
        assert client.post("/v1/guest/session", headers=headers).status_code == 403
        assert client.get("/v1/sessions", headers={"Origin": ORIGIN}).status_code == 200
        assert client.post(
            "/v1/repos/ingest", headers=headers, data={"url": "https://github.com/example/demo"}
        ).status_code == 403
        assert client.post(
            "/v1/agent/ask", headers=headers, json={"repo_id": "x", "query": "hi"}
        ).status_code == 403
        assert client.delete("/v1/sessions/nonexistent", headers=headers).status_code == 403


def test_disabling_guest_access_restores_auth(guest_settings, issued_key, monkeypatch):
    from app.main import app

    with TestClient(app) as client:
        token = _new_guest(client)
        assert client.get("/v1/sessions", headers={"Origin": ORIGIN}).status_code == 200
        monkeypatch.setenv("ENABLE_GUEST_ACCESS", "false")
        get_settings.cache_clear()
        client.cookies.set(GUEST_COOKIE, token)
        assert client.get("/v1/sessions", headers={"Origin": ORIGIN}).status_code == 401
        assert client.get("/v1/sessions", headers={"X-API-Key": issued_key}).status_code == 200


def test_guest_uses_existing_rate_limit_without_new_quota(guest_settings, monkeypatch):
    from app.main import app

    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "3")
    get_settings.cache_clear()
    with TestClient(app) as client:
        _new_guest(client)
        for _ in range(3):
            assert client.get("/v1/sessions", headers={"Origin": ORIGIN}).status_code == 200
        limited = client.get("/v1/sessions", headers={"Origin": ORIGIN})
        assert limited.status_code == 429
        assert int(limited.headers["Retry-After"]) >= 1
