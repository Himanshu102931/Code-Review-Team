"""Persistent sessions: ownership isolation, message storage and follow-up context."""

import json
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




def _write_cached_report(repo, findings, *, ran, skipped, secret_lines=None) -> None:
    from app.repo import static_checks

    (repo.root.parent / "static_report.json").write_text(
        json.dumps(
            {
                "fingerprint": static_checks._fingerprint(),
                "findings": [finding.model_dump(mode="json") for finding in findings],
                "scanners_ran": ran,
                "scanners_skipped": skipped,
                "symbols": {},
                "secret_lines": {
                    relative: sorted(lines)
                    for relative, lines in (secret_lines or {}).items()
                },
            }
        ),
        encoding="utf-8",
    )
def _set_clock(monkeypatch: pytest.MonkeyPatch, value: int) -> None:
    monkeypatch.setattr(store.time, "time", lambda: value)




def test_session_messages_restore_cached_scan_without_rescanning(monkeypatch) -> None:
    from app.main import app
    from app.repo import loader
    from app.schemas import Finding, Severity

    repo = loader.ingest_zip(
        build_zip({"app.py": "API_KEY = 'super-secret-value'\nprint('hello')\n"})
    )
    scan_finding = Finding(
        rule="Bandit B101",
        file="app.py",
        line_start=1,
        line_end=1,
        evidence_snippet="API_KEY = 'super-secret-value'",
        severity=Severity.HIGH,
        explanation="Hardcoded super-secret-value exposed.",
        category="security",
    )
    answer_finding = Finding(
        rule="answer-rule",
        file="app.py",
        line_start=2,
        line_end=2,
        evidence_snippet="print('hello')",
        severity=Severity.LOW,
        explanation="Per-answer finding.",
        category="bug",
    )
    _write_cached_report(
        repo,
        [scan_finding],
        ran=["gitleaks", "ruff"],
        skipped=["semgrep: executable not installed"],
        secret_lines={"app.py": {1}},
    )
    key_id, raw_key = issue_key("session-cache")
    store.record_repo_owner(repo.repo_id, key_id)
    session_id = store.create_session(key_id, repo.repo_id, "cached")
    store.append_exchange(session_id, key_id, "question", "answer", [answer_finding])

    def forbidden(*args, **kwargs):
        raise AssertionError("reopening a session must not clone or rescan")

    monkeypatch.setattr("app.repo.loader.ingest_git_url", forbidden)
    monkeypatch.setattr("app.repo.loader.ingest_zip", forbidden)
    monkeypatch.setattr("app.repo.static_checks.run_static_checks", forbidden)
    monkeypatch.setattr("app.main.run_static_checks", forbidden)

    with TestClient(app) as client:
        response = client.get(
            f"/v1/sessions/{session_id}/messages", headers=_headers(raw_key)
        )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["source_available"] is True
    assert payload["scan_available"] is True
    repository = payload["repository"]
    assert repository["repo_id"] == repo.repo_id
    assert repository["commit_sha"] == repo.commit_sha
    assert repository["file_count"] == 1
    assert repository["languages"] == ["python"]
    assert repository["scanners_ran"] == ["gitleaks", "ruff"]
    assert repository["scanners_skipped"] == ["semgrep: executable not installed"]
    assert repository["cache_hit"] is True
    assert repository["static_findings"][0]["rule"] == "Bandit B101"
    assert (
        repository["static_findings"][0]["evidence_snippet"]
        == "[REDACTED SECRET LINE]"
    )
    assert "super-secret-value" not in response.text
    assert [message["content"] for message in payload["messages"]] == ["question", "answer"]
    assert [finding["rule"] for finding in payload["messages"][1]["findings"]] == [
        "answer-rule"
    ]
    assert payload["messages"][1]["findings"][0]["evidence_snippet"] == "print('hello')"


def test_session_messages_distinguish_missing_from_zero_finding_scan() -> None:
    from app.main import app
    from app.repo import loader

    repo = loader.ingest_zip(build_zip({"app.py": "pass\n"}))
    key_id, raw_key = issue_key("session-scan-state")
    store.record_repo_owner(repo.repo_id, key_id)
    session_id = store.create_session(key_id, repo.repo_id, "state")
    store.append_exchange(session_id, key_id, "question", "answer")
    path = f"/v1/sessions/{session_id}/messages"
    with TestClient(app) as client:
        missing = client.get(path, headers=_headers(raw_key))
        assert missing.status_code == 200
        missing_payload = missing.json()
        assert missing_payload["source_available"] is True
        assert missing_payload["scan_available"] is False
        assert missing_payload["repository"] is None
        assert [message["content"] for message in missing_payload["messages"]] == [
            "question",
            "answer",
        ]

        _write_cached_report(repo, [], ran=["ruff"], skipped=[])
        zero = client.get(path, headers=_headers(raw_key))
        assert zero.status_code == 200
        zero_payload = zero.json()
        assert zero_payload["source_available"] is True
        assert zero_payload["scan_available"] is True
        assert zero_payload["repository"]["static_findings"] == []
        assert zero_payload["repository"]["scanners_ran"] == ["ruff"]


def test_session_messages_hides_cached_scan_from_other_key() -> None:
    from app.main import app
    from app.repo import loader
    from app.schemas import Finding, Severity

    repo = loader.ingest_zip(build_zip({"app.py": "print('hello')\n"}))
    finding = Finding(
        rule="Bandit B101",
        file="app.py",
        line_start=1,
        line_end=1,
        evidence_snippet="print('hello')",
        severity=Severity.HIGH,
        explanation="Example.",
        category="security",
    )
    _write_cached_report(repo, [finding], ran=["ruff"], skipped=[])
    owner_id, owner_key = issue_key("scan-owner")
    other_id, other_key = issue_key("scan-other")
    store.record_repo_owner(repo.repo_id, owner_id)
    store.record_repo_owner(repo.repo_id, other_id)
    session_id = store.create_session(owner_id, repo.repo_id, "owned")
    store.append_exchange(session_id, owner_id, "question", "answer")
    path = f"/v1/sessions/{session_id}/messages"
    with TestClient(app) as client:
        owned = client.get(path, headers=_headers(owner_key))
        assert owned.status_code == 200
        assert owned.json()["repository"]["repo_id"] == repo.repo_id
        denied = client.get(path, headers=_headers(other_key))
        assert denied.status_code == 404
        assert denied.json() == {"detail": "Session not found"}
        assert "repository" not in denied.text
        assert repo.repo_id not in denied.text
def test_retention_boundary_matches_purge_semantics(monkeypatch) -> None:
    from app.main import app

    clock = 2_000_000
    _set_clock(monkeypatch, clock)
    key_id, raw_key = issue_key("boundary")
    store.record_repo_owner("repo-boundary", key_id)
    session_id = store.create_session(key_id, "repo-boundary", "boundary")
    store.append_exchange(session_id, key_id, "question", "answer")
    retention = get_settings().session_retention_days * 86400
    _set_clock(monkeypatch, clock + retention)
    assert store.get_session(session_id, key_id)["id"] == session_id
    assert store.get_history(session_id, key_id) == [
        ("user", "question"),
        ("assistant", "answer"),
    ]
    with TestClient(app) as client:
        headers = _headers(raw_key)
        assert client.get(f"/v1/sessions/{session_id}", headers=headers).status_code == 200
        assert (
            client.get(f"/v1/sessions/{session_id}/messages", headers=headers).status_code
            == 200
        )

    _set_clock(monkeypatch, clock + retention + 1)
    with pytest.raises(FileNotFoundError):
        store.get_session(session_id, key_id)
    with pytest.raises(FileNotFoundError):
        store.get_history(session_id, key_id)
    with TestClient(app) as client:
        headers = _headers(raw_key)
        metadata = client.get(f"/v1/sessions/{session_id}", headers=headers)
        messages = client.get(f"/v1/sessions/{session_id}/messages", headers=headers)
        missing_metadata = client.get("/v1/sessions/not-a-session", headers=headers)
        missing_messages = client.get(
            "/v1/sessions/not-a-session/messages", headers=headers
        )
    assert metadata.status_code == 404
    assert messages.status_code == 404
    assert metadata.json() == missing_metadata.json() == {"detail": "Session not found"}
    assert messages.json() == missing_messages.json() == {"detail": "Session not found"}


def test_expired_session_reads_404_before_loading_cached_report(monkeypatch) -> None:
    from app.main import app
    from app.repo import loader
    from app.schemas import Finding, Severity

    clock = 1_800_100_000
    _set_clock(monkeypatch, clock)
    repo = loader.ingest_zip(build_zip({"app.py": "print('hello')\n"}))
    report_finding = Finding(
        rule="report-rule",
        file="app.py",
        line_start=1,
        line_end=1,
        evidence_snippet="print('hello')",
        severity=Severity.HIGH,
        explanation="EXPIRED REPORT FINDING",
        category="security",
    )
    _write_cached_report(repo, [report_finding], ran=["ruff"], skipped=[])
    answer_finding = Finding(
        rule="answer-rule",
        file="app.py",
        line_start=1,
        line_end=1,
        evidence_snippet="print('hello')",
        severity=Severity.LOW,
        explanation="EXPIRED ANSWER FINDING",
        category="bug",
    )
    key_id, raw_key = issue_key("expired-report")
    store.record_repo_owner(repo.repo_id, key_id)
    session_id = store.create_session(key_id, repo.repo_id, "expired")
    store.append_exchange(
        session_id, key_id, "old question", "old answer", [answer_finding]
    )
    retention = get_settings().session_retention_days * 86400
    _set_clock(monkeypatch, clock + retention + 1)

    def forbidden(*args, **kwargs):
        raise AssertionError("expired session must not load cached repository data")

    monkeypatch.setattr("app.sessions._cached_repository", forbidden)
    monkeypatch.setattr("app.sessions.read_cached_report", forbidden)
    with TestClient(app) as client:
        headers = _headers(raw_key)
        metadata = client.get(f"/v1/sessions/{session_id}", headers=headers)
        messages = client.get(f"/v1/sessions/{session_id}/messages", headers=headers)
        missing_metadata = client.get("/v1/sessions/not-a-session", headers=headers)
        missing_messages = client.get(
            "/v1/sessions/not-a-session/messages", headers=headers
        )
    assert metadata.status_code == messages.status_code == 404
    assert metadata.json() == missing_metadata.json()
    assert messages.json() == missing_messages.json()
    for response in (metadata, messages):
        assert "old question" not in response.text
        assert "old answer" not in response.text
        assert "EXPIRED ANSWER FINDING" not in response.text
        assert "EXPIRED REPORT FINDING" not in response.text
        assert "repository" not in response.text


def test_expired_follow_up_returns_404_before_model_call_after_lookup(monkeypatch, quiet_review) -> None:
    from app.main import app
    from app.repo import loader

    clock = 1_800_200_500
    _set_clock(monkeypatch, clock)
    repo = loader.ingest_zip(build_zip({"app.py": "pass\n"}))
    key_id, raw_key = issue_key("expired-after-lookup")
    store.record_repo_owner(repo.repo_id, key_id)
    session_id = store.create_session(key_id, repo.repo_id, "expired")
    store.append_exchange(session_id, key_id, "old question", "old answer")
    retention = get_settings().session_retention_days * 86400
    called = {"plan": False}
    real_get_history = store.get_history

    def expired_get_history(*args, **kwargs):
        _set_clock(monkeypatch, clock + retention + 1)
        return real_get_history(*args, **kwargs)

    def forbidden_plan(auth, role):
        called["plan"] = True
        raise AssertionError("expired follow-up must not resolve a model plan")

    monkeypatch.setattr(store, "get_history", expired_get_history)
    monkeypatch.setattr("app.main.resolve_model_plan", forbidden_plan)
    with TestClient(app) as client:
        response = client.post(
            "/v1/agent/ask",
            headers=_headers(raw_key),
            json={"session_id": session_id, "query": "follow up"},
        )
    assert response.status_code == 404
    assert response.json() == {"detail": "Session not found"}
    assert called["plan"] is False
    assert quiet_review.state["prompts"] == []


def test_expired_follow_up_returns_404_before_model_call(quiet_review, monkeypatch) -> None:
    from app.main import app
    from app.repo import loader

    clock = 1_800_200_000
    _set_clock(monkeypatch, clock)
    repo = loader.ingest_zip(build_zip({"app.py": "pass\n"}))
    key_id, raw_key = issue_key("expired-follow-up")
    store.record_repo_owner(repo.repo_id, key_id)
    session_id = store.create_session(key_id, repo.repo_id, "expired")
    store.append_exchange(session_id, key_id, "old question", "old answer")
    retention = get_settings().session_retention_days * 86400
    _set_clock(monkeypatch, clock + retention + 1)
    called = {"plan": False}

    def forbidden_plan(auth, role):
        called["plan"] = True
        raise AssertionError("expired follow-up must not resolve a model plan")

    monkeypatch.setattr("app.main.resolve_model_plan", forbidden_plan)
    with TestClient(app) as client:
        response = client.post(
            "/v1/agent/ask",
            headers=_headers(raw_key),
            json={"session_id": session_id, "query": "follow up"},
        )
    assert response.status_code == 404
    assert response.json() == {"detail": "Session not found"}
    assert called["plan"] is False
    assert quiet_review.state["prompts"] == []


def test_expired_cleanup_during_active_review_fails_closed(quiet_review, monkeypatch) -> None:
    from types import SimpleNamespace

    from app.agents.team import AnalysisResult
    from app.main import app
    from app.repo import loader
    from app.schemas import Finding, Severity

    clock = 1_800_350_000
    clock_state = {"now": clock}
    monkeypatch.setattr(store.time, "time", lambda: clock_state["now"])
    repo = loader.ingest_zip(build_zip({"app.py": "pass\n"}))
    key_id, raw_key = issue_key("expired-cleanup-mid-review")
    store.record_repo_owner(repo.repo_id, key_id)
    session_id = store.create_session(key_id, repo.repo_id, "expires")
    store.append_exchange(session_id, key_id, "old question", "old answer")
    retention = get_settings().session_retention_days * 86400

    class CleanupAgent:
        async def run(self, prompt, usage_limits=None):
            clock_state["now"] = clock + retention + 1
            store.purge_expired_sessions()
            output = AnalysisResult(
                answer="late answer",
                findings=[
                    Finding(
                        rule="late-rule",
                        file="app.py",
                        line_start=1,
                        line_end=1,
                        evidence_snippet="pass",
                        severity=Severity.HIGH,
                        explanation="Late finding.",
                        category="bug",
                    )
                ],
            )
            return SimpleNamespace(output=output, usage=None)

    class ClosingPlan:
        async def close(self) -> None:
            return None

    monkeypatch.setattr(
        "app.agents.team.make_agent",
        lambda *args, **kwargs: (CleanupAgent(), ClosingPlan()),
    )
    with TestClient(app) as client:
        with client.stream(
            "POST",
            "/v1/agent/ask",
            headers=_headers(raw_key),
            json={
                "session_id": session_id,
                "query": "late question",
                "mode": "bugs",
            },
        ) as response:
            assert response.status_code == 200
            events = parse_sse(response.iter_lines())
    assert any(
        event == "error" and "Session expired" in data.get("detail", "")
        for event, data in events
    )
    assert not any(event == "result" for event, _ in events)
    with store.connection() as conn:
        session_count = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        message_count = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        finding_count = conn.execute("SELECT COUNT(*) FROM answer_findings").fetchone()[0]
    assert session_count == 0
    assert message_count == 0
    assert finding_count == 0


def test_append_rejects_session_expiring_during_review(quiet_review, monkeypatch) -> None:
    from types import SimpleNamespace

    from app.agents.team import AnalysisResult
    from app.main import app
    from app.repo import loader
    from app.schemas import Finding, Severity

    clock = 1_800_300_000
    clock_state = {"now": clock}
    monkeypatch.setattr(store.time, "time", lambda: clock_state["now"])
    repo = loader.ingest_zip(build_zip({"app.py": "pass\n"}))
    key_id, raw_key = issue_key("expires-mid-review")
    store.record_repo_owner(repo.repo_id, key_id)
    session_id = store.create_session(key_id, repo.repo_id, "expires")
    store.append_exchange(session_id, key_id, "old question", "old answer")
    retention = get_settings().session_retention_days * 86400

    class AdvancingAgent:
        async def run(self, prompt, usage_limits=None):
            clock_state["now"] = clock + retention + 1
            output = AnalysisResult(
                answer="late answer",
                findings=[
                    Finding(
                        rule="late-rule",
                        file="app.py",
                        line_start=1,
                        line_end=1,
                        evidence_snippet="pass",
                        severity=Severity.HIGH,
                        explanation="Late finding.",
                        category="bug",
                    )
                ],
            )
            return SimpleNamespace(output=output, usage=None)

    class ClosingPlan:
        async def close(self) -> None:
            return None

    monkeypatch.setattr(
        "app.agents.team.make_agent",
        lambda *args, **kwargs: (AdvancingAgent(), ClosingPlan()),
    )
    with TestClient(app) as client:
        with client.stream(
            "POST",
            "/v1/agent/ask",
            headers=_headers(raw_key),
            json={
                "session_id": session_id,
                "query": "late question",
                "mode": "bugs",
            },
        ) as response:
            assert response.status_code == 200
            events = parse_sse(response.iter_lines())
    assert any(
        event == "error" and "Session expired" in data.get("detail", "")
        for event, data in events
    )
    assert not any(event == "result" for event, _ in events)
    with store.connection() as conn:
        sessions = conn.execute("SELECT id, updated_at FROM sessions").fetchall()
        messages = conn.execute(
            "SELECT content FROM messages WHERE session_id = ? ORDER BY seq",
            (session_id,),
        ).fetchall()
        late_findings = conn.execute(
            "SELECT COUNT(*) FROM answer_findings WHERE findings_json LIKE '%late-rule%'"
        ).fetchone()[0]
    assert len(sessions) == 1
    assert sessions[0]["id"] == session_id
    assert sessions[0]["updated_at"] == clock
    assert [row["content"] for row in messages] == ["old question", "old answer"]
    assert late_findings == 0


def test_deleted_session_mid_review_still_recovers_with_new_session(
    quiet_review, monkeypatch
) -> None:
    from types import SimpleNamespace

    from app.agents.team import AnalysisResult
    from app.main import app
    from app.repo import loader

    clock = 1_800_400_000
    _set_clock(monkeypatch, clock)
    repo = loader.ingest_zip(build_zip({"app.py": "pass\n"}))
    key_id, raw_key = issue_key("deleted-mid-review")
    store.record_repo_owner(repo.repo_id, key_id)
    session_id = store.create_session(key_id, repo.repo_id, "deleted")
    store.append_exchange(session_id, key_id, "old question", "old answer")

    class DeletingAgent:
        async def run(self, prompt, usage_limits=None):
            assert store.delete_session(session_id, key_id)
            output = AnalysisResult(answer="recovered answer", findings=[])
            return SimpleNamespace(output=output, usage=None)

    class ClosingPlan:
        async def close(self) -> None:
            return None

    monkeypatch.setattr(
        "app.agents.team.make_agent",
        lambda *args, **kwargs: (DeletingAgent(), ClosingPlan()),
    )
    with TestClient(app) as client:
        with client.stream(
            "POST",
            "/v1/agent/ask",
            headers=_headers(raw_key),
            json={
                "session_id": session_id,
                "query": "new question",
                "mode": "bugs",
            },
        ) as response:
            assert response.status_code == 200
            events = parse_sse(response.iter_lines())
    results = [data for event, data in events if event == "result"]
    assert results
    new_session_id = results[-1]["session_id"]
    assert new_session_id and new_session_id != session_id
    with store.connection() as conn:
        old = conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE id = ?", (session_id,)
        ).fetchone()[0]
        rows = conn.execute(
            "SELECT role, content FROM messages WHERE session_id = ? ORDER BY seq",
            (new_session_id,),
        ).fetchall()
    assert old == 0
    assert [(row["role"], row["content"]) for row in rows] == [
        ("user", "new question"),
        ("assistant", "recovered answer"),
    ]


def test_retention_cleanup_removes_dependent_records(monkeypatch) -> None:
    from app.schemas import Finding, Severity

    clock = 1_800_500_000
    _set_clock(monkeypatch, clock)
    key_id, _ = issue_key("cleanup-records")
    store.record_repo_owner("repo-cleanup", key_id)
    session_id = store.create_session(key_id, "repo-cleanup", "cleanup")
    finding = Finding(
        rule="cleanup-rule",
        file="app.py",
        line_start=1,
        line_end=1,
        evidence_snippet="pass",
        severity=Severity.LOW,
        explanation="Cleanup finding.",
        category="bug",
    )
    store.append_exchange(session_id, key_id, "question", "answer", [finding])
    retention = get_settings().session_retention_days * 86400
    _set_clock(monkeypatch, clock + retention + 1)
    assert store.list_sessions(key_id) == []
    with store.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM answer_findings").fetchone()[0] == 0
