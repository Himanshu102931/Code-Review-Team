import hashlib
import hmac
import secrets
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from fastapi import Header, HTTPException, Request
from pydantic import SecretStr

from app.config import get_settings


def _connect() -> sqlite3.Connection:
    database = get_settings().api_key_db
    database.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute(
        "CREATE TABLE IF NOT EXISTS api_keys ("
        "id TEXT PRIMARY KEY, label TEXT NOT NULL, key_hash TEXT NOT NULL, "
        "created_at INTEGER NOT NULL, revoked_at INTEGER)"
    )
    connection.execute(
        "CREATE TABLE IF NOT EXISTS usage ("
        "id INTEGER PRIMARY KEY, key_id TEXT NOT NULL, occurred_at INTEGER NOT NULL, "
        "route TEXT NOT NULL, status INTEGER NOT NULL DEFAULT 200)"
    )
    connection.execute("CREATE INDEX IF NOT EXISTS usage_window ON usage(key_id, occurred_at)")
    return connection


@contextmanager
def _connection(immediate: bool = False) -> Iterator[sqlite3.Connection]:
    connection = _connect()
    try:
        with connection:
            if immediate:
                connection.execute("BEGIN IMMEDIATE")
            yield connection
    finally:
        connection.close()


def issue_key(label: str) -> tuple[str, str]:
    raw_key = secrets.token_urlsafe(32)
    key_id = secrets.token_hex(6)
    digest = hashlib.sha256(raw_key.encode()).hexdigest()
    with _connection() as connection:
        connection.execute(
            "INSERT INTO api_keys (id, label, key_hash, created_at) VALUES (?, ?, ?, ?)",
            (key_id, label, digest, int(time.time())),
        )
    return key_id, raw_key


def list_keys() -> list[dict[str, object]]:
    with _connection() as connection:
        rows = connection.execute(
            "SELECT id, label, created_at, revoked_at FROM api_keys ORDER BY created_at DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def revoke_key(key_id: str) -> bool:
    with _connection() as connection:
        cursor = connection.execute(
            "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (int(time.time()), key_id),
        )
    return cursor.rowcount > 0


def verify_and_record(raw_key: str, route: str) -> str:
    digest = hashlib.sha256(raw_key.encode()).hexdigest()
    now = int(time.time())
    settings = get_settings()
    with _connection(immediate=True) as connection:
        rows = connection.execute(
            "SELECT id, key_hash FROM api_keys WHERE revoked_at IS NULL"
        ).fetchall()
        key_id = None
        for row in rows:
            if hmac.compare_digest(digest, row["key_hash"]):
                key_id = row["id"]
        if key_id is None:
            raise HTTPException(status_code=401, detail="Invalid API key")
        connection.execute(
            "DELETE FROM usage WHERE key_id = ? AND occurred_at < ?",
            (key_id, now - settings.rate_limit_window_seconds),
        )
        count = connection.execute(
            "SELECT COUNT(*) FROM usage WHERE key_id = ? AND occurred_at >= ?",
            (key_id, now - settings.rate_limit_window_seconds),
        ).fetchone()[0]
        if count >= settings.rate_limit_requests:
            raise HTTPException(status_code=429, detail="API key rate limit exceeded")
        connection.execute(
            "INSERT INTO usage (key_id, occurred_at, route, status) VALUES (?, ?, ?, ?)",
            (key_id, now, route, 200),
        )
    return key_id


@dataclass(frozen=True)
class AuthContext:
    key_id: str
    provider: str | None = None
    provider_key: SecretStr | None = None


async def authenticate(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    x_provider_key: str | None = Header(default=None, alias="X-Provider-Key"),
    x_provider: str | None = Header(default=None, alias="X-Provider"),
) -> AuthContext:
    if not x_api_key:
        raise HTTPException(status_code=401, detail="X-API-Key header is required")
    key_id = verify_and_record(x_api_key, request.url.path)
    if x_provider_key and x_provider not in {"gemini", "groq", "openrouter"}:
        raise HTTPException(
            status_code=400,
            detail="X-Provider must be gemini, groq, or openrouter",
        )
    if x_provider and not x_provider_key:
        raise HTTPException(status_code=400, detail="X-Provider-Key is required with X-Provider")
    return AuthContext(
        key_id=key_id,
        provider=x_provider,
        provider_key=SecretStr(x_provider_key) if x_provider_key else None,
    )
