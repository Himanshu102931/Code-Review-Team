"""API-key authentication, revocation, rate limiting and key-management surface."""

import sqlite3
import threading
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.auth import issue_key, list_keys, revoke_key, verify_and_record
from app.config import get_settings

pytestmark = pytest.mark.usefixtures("isolated_settings")


def _headers(raw_key: str) -> dict[str, str]:
    return {"X-API-Key": raw_key}


def test_missing_and_invalid_credentials_return_401() -> None:
    from app.main import app

    with TestClient(app) as client:
        missing = client.post("/v1/repos/ingest")
        assert missing.status_code == 401
        invalid = client.post("/v1/repos/ingest", headers=_headers("not-a-real-key"))
        assert invalid.status_code == 401


def test_revoked_key_is_rejected_immediately_over_http() -> None:
    from app.main import app

    key_id, raw_key = issue_key("revoked")
    assert revoke_key(key_id)
    with TestClient(app) as client:
        response = client.post("/v1/repos/ingest", headers=_headers(raw_key))
        assert response.status_code == 401


def test_rate_limit_returns_429_with_retry_after(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.main import app

    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "3")
    get_settings.cache_clear()
    _, raw_key = issue_key("limited")
    with TestClient(app) as client:
        for _ in range(3):
            # authenticate runs before the handler, so each request consumes quota
            response = client.post("/v1/repos/ingest", headers=_headers(raw_key))
            assert response.status_code == 422
        blocked = client.post("/v1/repos/ingest", headers=_headers(raw_key))
        assert blocked.status_code == 429
        retry_after = blocked.headers.get("Retry-After")
        assert retry_after is not None
        assert 1 <= int(retry_after) <= get_settings().rate_limit_window_seconds


def test_rate_limit_is_atomic_under_concurrency(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "50")
    get_settings.cache_clear()
    _, raw_key = issue_key("burst")
    counts: list[int] = []
    results_lock = threading.Lock()
    barrier = threading.Barrier(8)

    def worker() -> None:
        barrier.wait()
        allowed = 0
        for _ in range(40):
            try:
                verify_and_record(raw_key, "/v1/agent/ask")
                allowed += 1
            except HTTPException as error:
                assert error.status_code == 429
        with results_lock:
            counts.append(allowed)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    # every attempt either succeeded or was rejected with 429; the window admits exactly 50
    assert sum(counts) == 50


def test_revoked_and_unknown_credentials_do_not_consume_rate_limit() -> None:
    key_id, raw_key = issue_key("victim")
    assert revoke_key(key_id)
    for _ in range(5):
        with pytest.raises(HTTPException) as error:
            verify_and_record(raw_key, "/v1/health")
        assert error.value.status_code == 401
    with pytest.raises(HTTPException) as unknown:
        verify_and_record("definitely-wrong", "/v1/health")
    assert unknown.value.status_code == 401
    # a fresh key still has full quota after those rejections
    _, fresh_key = issue_key("fresh")
    assert verify_and_record(fresh_key, "/v1/health")


def test_no_key_management_http_routes_exist() -> None:
    from app.main import app

    paths = list(app.openapi()["paths"])
    assert paths, "OpenAPI document must expose routes"
    # key management is CLI-only (scripts/create_api_key.py)
    assert all("key" not in path.lower() for path in paths), paths


def test_usage_accounting_and_no_raw_key_storage() -> None:
    key_id, raw_key = issue_key("usage")
    assert verify_and_record(raw_key, "/v1/health") == key_id
    entry = next(item for item in list_keys() if item["id"] == key_id)
    assert entry["last_used_at"] is not None
    assert entry["last_used_at"] >= entry["created_at"]

    database: Path = get_settings().db_path
    stored = database.read_bytes()
    wal = database.with_name(database.name + "-wal")
    if wal.exists():
        stored += wal.read_bytes()
    assert raw_key.encode() not in stored


def test_database_uses_wal_and_foreign_keys() -> None:
    from app.db import connect

    connection: sqlite3.Connection = connect()
    try:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    finally:
        connection.close()
