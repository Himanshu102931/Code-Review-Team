import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass

from fastapi import Header, HTTPException, Request
from pydantic import SecretStr

from app.config import get_settings
from app.db import connection


def issue_key(label: str) -> tuple[str, str]:
    raw_key = secrets.token_urlsafe(32)
    key_id = secrets.token_hex(6)
    digest = hashlib.sha256(raw_key.encode()).hexdigest()
    with connection() as conn:
        conn.execute(
            "INSERT INTO api_keys (id, label, key_hash, created_at) VALUES (?, ?, ?, ?)",
            (key_id, label, digest, int(time.time())),
        )
    return key_id, raw_key


def list_keys() -> list[dict[str, object]]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT id, label, created_at, revoked_at, last_used_at FROM api_keys "
            "ORDER BY created_at DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def revoke_key(key_id: str) -> bool:
    with connection() as conn:
        cursor = conn.execute(
            "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (int(time.time()), key_id),
        )
    return cursor.rowcount > 0


def verify_and_record(raw_key: str, route: str) -> str:
    digest = hashlib.sha256(raw_key.encode()).hexdigest()
    now = int(time.time())
    settings = get_settings()
    with connection(immediate=True) as conn:
        rows = conn.execute(
            "SELECT id, key_hash, label FROM api_keys WHERE revoked_at IS NULL"
        ).fetchall()
        key_id = None
        limit = settings.rate_limit_requests
        for row in rows:
            if hmac.compare_digest(digest, row["key_hash"]):
                if row["label"].startswith("class-agent:"):
                    if route != "/v1/agent/review":
                        raise HTTPException(status_code=403, detail="Use the class review endpoint")
                    limit = min(limit, 6)
                key_id = row["id"]
        if key_id is None:
            raise HTTPException(status_code=401, detail="Invalid API key")
        conn.execute(
            "DELETE FROM usage WHERE key_id = ? AND occurred_at < ?",
            (key_id, now - settings.rate_limit_window_seconds),
        )
        oldest = conn.execute(
            "SELECT MIN(occurred_at) FROM usage WHERE key_id = ? AND occurred_at >= ?",
            (key_id, now - settings.rate_limit_window_seconds),
        ).fetchone()[0]
        count = conn.execute(
            "SELECT COUNT(*) FROM usage WHERE key_id = ? AND occurred_at >= ?",
            (key_id, now - settings.rate_limit_window_seconds),
        ).fetchone()[0]
        if count >= limit:
            retry_after = max(
                1,
                settings.rate_limit_window_seconds - (now - (oldest or now)),
            )
            raise HTTPException(
                status_code=429,
                detail="API key rate limit exceeded",
                headers={"Retry-After": str(retry_after)},
            )
        conn.execute(
            "INSERT INTO usage (key_id, occurred_at, route, status) VALUES (?, ?, ?, ?)",
            (key_id, now, route, 200),
        )
        conn.execute(
            "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
            (now, key_id),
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
    if (
        not x_api_key
        and get_settings().environment == "development"
        and request.client and request.client.host == "127.0.0.1"
        and request.headers.get("host") == "127.0.0.1:8001"
        and request.headers.get("origin") == "http://localhost:3001"
        and request.headers.get("x-local-ui") == "1"
        and not request.headers.get("x-forwarded-for")
    ):
        x_api_key = getattr(request.app.state, "local_ui_key", None)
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
