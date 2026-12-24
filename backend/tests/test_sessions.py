"""Persistent sessions: ownership isolation, message storage and follow-up context."""

import time

import pytest
from conftest import build_zip, mini_zip, parse_sse
from fastapi.testclient import TestClient

from app import store
from app.auth import issue_key
from app.config import get_settings
from app.db import connection

pytestmark = pytest.mark.usefixtures("isolated_settings")


def _message_count(session_id: str) -> int:
    with connection() as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM messages WHERE session_id = ?",
            (session_id,),
        ).fetchone()[0]


def _headers(raw_key: str) -> dict[str, str]:
    return {"X-API-Key": raw_key}


def _ingest(client: TestClient, raw_key: str, data: bytes) -> str:
    response = client.post(
        "/v1/repos/ingest",
        headers=_headers(raw_key),
        files={"file": ("repo.zip", data, "application/zip")},
    )
    assert response.status_code == 200, response.text
    return response.json()["repo_id"]


def _ask(client: TestClient, raw_key: str, payload: dict) -> list[tuple[str, dict]]:
    with client.stream(
        "POST",
        "/v1/agent/ask",
        headers=_headers(raw_key),
        json=payload,
        timeout=30,
    ) as response:
        assert response.status_code == 200, response.read()
        return parse_sse(response.iter_lines())


def test_session_crud_and_listing() -> None:
    from app.main import app

    _, raw_key = issue_key("owner")
    with TestClient(app) as client:
        repo_id = _ingest(client, raw_key, mini_zip())
        created = client.post(
            "/v1/sessions",
            headers=_headers(raw_key),
            json={"repo_id": repo_id, "title": "first review"},
        )
        assert created.status_code == 201, created.text
        session = created.json()
        assert session["repo_id"] == repo_id
        assert session["message_count"] == 0

        listed = client.get("/v1/sessions", headers=_headers(raw_key))
        assert listed.status_code == 200
        assert [item["id"] for item in listed.json()["sessions"]] == [session["id"]]

        fetched = client.get(f"/v1/sessions/{session['id']}", headers=_headers(raw_key))
        assert fetched.status_code == 200
        assert fetched.json()["title"] == "first review"

        deleted = client.delete(f"/v1/sessions/{session['id']}", headers=_headers(raw_key))
        assert deleted.status_code == 204
        assert (
            client.get(f"/v1/sessions/{session['id']}", headers=_headers(raw_key)).status_code
            == 404
        )
        assert (
            client.delete(f"/v1/sessions/{session['id']}", headers=_headers(raw_key)).status_code
            == 404
        )


def test_cross_key_isolation_for_repositories_and_sessions() -> None:
    from app.main import app

    _, key_a = issue_key("alice")
    _, key_b = issue_key("bob")
    with TestClient(app) as client:
        repo_id = _ingest(client, key_a, mini_zip())
        session = client.post(
            "/v1/sessions",
            headers=_headers(key_a),
            json={"repo_id": repo_id},
        ).json()

        # B cannot read, list, delete or message A's session
        assert (
            client.get(f"/v1/sessions/{session['id']}", headers=_headers(key_b)).status_code == 404
        )
        assert client.get("/v1/sessions", headers=_headers(key_b)).json() == {"sessions": []}
        assert (
            client.delete(f"/v1/sessions/{session['id']}", headers=_headers(key_b)).status_code
            == 404
        )
        assert (
            client.get(
                f"/v1/sessions/{session['id']}/messages", headers=_headers(key_b)
            ).status_code
            == 404
        )
        # B cannot create a session for, or ask about, A's repository
        assert (
            client.post(
                "/v1/sessions", headers=_headers(key_b), json={"repo_id": repo_id}
            ).status_code
            == 404
        )
        blocked = client.post(
            "/v1/agent/ask",
            headers=_headers(key_b),
            json={"repo_id": repo_id, "query": "hi"},
        )
        assert blocked.status_code == 404

        # Content dedup still applies: B's own ingest of the same bytes grants B ownership
        deduped = _ingest(client, key_b, mini_zip())
        assert deduped == repo_id
        assert (
            client.post(
                "/v1/sessions", headers=_headers(key_b), json={"repo_id": repo_id}
            ).status_code
            == 201
        )


def test_ask_requires_repo_or_session() -> None:
    from app.main import app

    _, raw_key = issue_key("bad-ask")
    with TestClient(app) as client:
        response = client.post("/v1/agent/ask", headers=_headers(raw_key), json={"query": "hello"})
        assert response.status_code == 422


def test_ask_rejects_repo_mismatching_session() -> None:
    from app.main import app

    _, raw_key = issue_key("mismatch")
    with TestClient(app) as client:
        repo_a = _ingest(client, raw_key, mini_zip())
        repo_b = _ingest(client, raw_key, build_zip({"other.py": "x = 1\n"}))
        session = client.post(
            "/v1/sessions", headers=_headers(raw_key), json={"repo_id": repo_a}
        ).json()
        response = client.post(
            "/v1/agent/ask",
            headers=_headers(raw_key),
            json={"session_id": session["id"], "repo_id": repo_b, "query": "q"},
        )
        assert response.status_code == 422


def test_ask_creates_session_and_persists_messages(quiet_review) -> None:
    from app.main import app

    _, raw_key = issue_key("persist")
    with TestClient(app) as client:
        repo_id = _ingest(client, raw_key, mini_zip())
        events = _ask(
            client,
            raw_key,
            {"repo_id": repo_id, "query": "what is wrong here?", "mode": "bugs"},
        )
        result = dict(events)["result"]
        session_id = result["session_id"]
        assert session_id

        messages = client.get(
            f"/v1/sessions/{session_id}/messages", headers=_headers(raw_key)
        ).json()["messages"]
        assert [message["role"] for message in messages] == ["user", "assistant"]
        assert messages[0]["content"] == "what is wrong here?"
        assert messages[1]["content"] == quiet_review.state["answer"]


def test_follow_up_uses_history_without_repo_reingest(quiet_review) -> None:
    from app.main import app

    _, raw_key = issue_key("followup")
    with TestClient(app) as client:
        repo_id = _ingest(client, raw_key, mini_zip())
        quiet_review.state["answer"] = "the first answer"
        first = _ask(
            client,
            raw_key,
            {"repo_id": repo_id, "query": "first question about the bug", "mode": "bugs"},
        )
        session_id = dict(first)["result"]["session_id"]
        quiet_review.state["answer"] = "the second answer"
        quiet_review.state["prompts"].clear()

        # follow-up: session only, no repo_id, no re-ingest
        second = _ask(
            client,
            raw_key,
            {"session_id": session_id, "query": "and what about security?", "mode": "security"},
        )
        assert "result" in dict(second)
        follow_up_prompt = quiet_review.state["prompts"][-1]
        assert "first question about the bug" in follow_up_prompt
        assert "the first answer" in follow_up_prompt

        messages = client.get(
            f"/v1/sessions/{session_id}/messages", headers=_headers(raw_key)
        ).json()["messages"]
        assert len(messages) == 4
        assert messages[2]["content"] == "and what about security?"


def test_session_creation_limit_returns_409(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.main import app

    monkeypatch.setenv("MAX_SESSIONS_PER_KEY", "2")
    get_settings.cache_clear()
    _, raw_key = issue_key("limited-sessions")
    with TestClient(app) as client:
        repo_id = _ingest(client, raw_key, mini_zip())
        for _ in range(2):
            assert (
                client.post(
                    "/v1/sessions", headers=_headers(raw_key), json={"repo_id": repo_id}
                ).status_code
                == 201
            )
        blocked = client.post("/v1/sessions", headers=_headers(raw_key), json={"repo_id": repo_id})
        assert blocked.status_code == 409


def test_message_limit_trims_oldest(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.auth import issue_key as issue

    monkeypatch.setenv("MAX_MESSAGES_PER_SESSION", "4")
    get_settings.cache_clear()
    key_id, _ = issue("trimmer")
    repo_id = "repo-for-trim"
    store.record_repo_owner(repo_id, key_id)
    session_id = store.create_session(key_id, repo_id)
    for index in range(3):
        store.append_exchange(session_id, key_id, f"user-{index}", f"bot-{index}")
    assert _message_count(session_id) == 4
    with store.connection() as conn:
        rows = conn.execute(
            "SELECT role, content FROM messages WHERE session_id = ? ORDER BY seq",
            (session_id,),
        ).fetchall()
    assert [(row["role"], row["content"]) for row in rows] == [
        ("user", "user-1"),
        ("assistant", "bot-1"),
        ("user", "user-2"),
        ("assistant", "bot-2"),
    ]


def test_retention_purges_stale_sessions() -> None:
    from app.auth import issue_key as issue

    key_id, _ = issue("stale")
    repo_id = "repo-for-retention"
    store.record_repo_owner(repo_id, key_id)
    session_id = store.create_session(key_id, repo_id)
    cutoff = int(time.time()) - (get_settings().session_retention_days + 1) * 86400
    with store.connection(immediate=True) as conn:
        conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (cutoff, session_id))
    assert store.list_sessions(key_id) == []
    assert _message_count(session_id) == 0  # messages cascade on delete


def test_history_is_bounded_by_count_and_characters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.auth import issue_key as issue

    monkeypatch.setenv("HISTORY_MAX_MESSAGES", "4")
    monkeypatch.setenv("HISTORY_MAX_CHARS", "500")
    get_settings.cache_clear()
    key_id, _ = issue("bounded")
    repo_id = "repo-for-history"
    store.record_repo_owner(repo_id, key_id)
    session_id = store.create_session(key_id, repo_id)
    filler = "x" * 190
    for index in range(3):
        store.append_exchange(session_id, key_id, f"u{index} {filler}", f"a{index} {filler}")
    history = store.get_history(session_id, key_id)
    assert len(history) <= 4
    assert sum(len(content) for _, content in history) <= 500
    # the newest turn is always present
    assert history[-1][1].startswith("a2")


def test_session_get_requires_ownership_store_level() -> None:
    from app.auth import issue_key as issue

    key_a, _ = issue("a")
    key_b, _ = issue("b")
    store.record_repo_owner("shared-repo", key_a)
    session_id = store.create_session(key_a, "shared-repo")
    assert store.get_session(session_id, key_a)["id"] == session_id
    with pytest.raises(FileNotFoundError):
        store.get_session(session_id, key_b)
    with pytest.raises(FileNotFoundError):
        store.get_history(session_id, key_b)
    with pytest.raises(FileNotFoundError):
        store.append_exchange(session_id, key_b, "u", "a")
    assert store.delete_session(session_id, key_b) is False
    assert store.delete_session(session_id, key_a) is True
