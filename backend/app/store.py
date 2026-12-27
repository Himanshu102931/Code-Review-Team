"""Repository ownership and persistent conversation sessions.

Ownership is stored per API-key identity: ingesting a repository records the caller's
key as an owner of the (content-deduplicated) repository id, and every repository or
session operation re-validates ownership against the caller. Raw API keys are never
stored here; only the opaque key id issued by app.auth is used.
"""

import json
import secrets
import time
from typing import Literal

from app.config import get_settings
from app.db import connection
from app.schemas import Finding


class SessionLimitError(Exception):
    """Raised when an API key already owns the maximum number of sessions."""


class SessionExpiredError(FileNotFoundError):
    """Raised when a session exists but has passed its retention boundary."""


def _expiry_cutoff(now: int) -> int:
    return now - get_settings().session_retention_days * 86400


def _is_expired(updated_at: int, now: int) -> bool:
    return updated_at < _expiry_cutoff(now)


def is_session_expired(updated_at: int, now: int | None = None) -> bool:
    current = int(time.time()) if now is None else now
    return _is_expired(updated_at, current)


def record_repo_owner(repo_id: str, key_id: str) -> None:
    with connection() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO repo_owners (repo_id, key_id, created_at) VALUES (?, ?, ?)",
            (repo_id, key_id, int(time.time())),
        )


def owns_repo(repo_id: str, key_id: str) -> bool:
    with connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM repo_owners WHERE repo_id = ? AND key_id = ?",
            (repo_id, key_id),
        ).fetchone()
    return row is not None


def require_repo_owner(repo_id: str, key_id: str) -> None:
    """Raise FileNotFoundError for repositories the key does not own (404, no existence leak)."""
    if not owns_repo(repo_id, key_id):
        raise FileNotFoundError("Repository not found in the local cache")


def purge_expired_sessions() -> None:
    cutoff = _expiry_cutoff(int(time.time()))
    with connection() as conn:
        conn.execute(
            "DELETE FROM sessions WHERE updated_at < ?",
            (cutoff,),
        )


def create_session(key_id: str, repo_id: str, title: str = "") -> str:
    settings = get_settings()
    purge_expired_sessions()
    now = int(time.time())
    with connection(immediate=True) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE key_id = ?",
            (key_id,),
        ).fetchone()[0]
        if count >= settings.max_sessions_per_key:
            raise SessionLimitError(
                f"Session limit of {settings.max_sessions_per_key} reached for this API key"
            )
        session_id = secrets.token_hex(8)
        conn.execute(
            "INSERT INTO sessions (id, key_id, repo_id, title, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (session_id, key_id, repo_id, title[:200], now, now),
        )
    return session_id


def _session_row(session_id: str, key_id: str):
    with connection() as conn:
        return conn.execute(
            "SELECT id, key_id, repo_id, title, created_at, updated_at "
            "FROM sessions WHERE id = ? AND key_id = ?",
            (session_id, key_id),
        ).fetchone()


def get_session(session_id: str, key_id: str) -> dict[str, object]:
    row = _session_row(session_id, key_id)
    if row is None or _is_expired(int(row["updated_at"]), int(time.time())):
        raise FileNotFoundError("Session not found")
    session = dict(row)
    with connection() as conn:
        session["message_count"] = conn.execute(
            "SELECT COUNT(*) FROM messages WHERE session_id = ?",
            (session_id,),
        ).fetchone()[0]
    return session


def list_sessions(key_id: str) -> list[dict[str, object]]:
    purge_expired_sessions()
    with connection() as conn:
        rows = conn.execute(
            "SELECT s.id, s.repo_id, s.title, s.created_at, s.updated_at, "
            "(SELECT COUNT(*) FROM messages m WHERE m.session_id = s.id) AS message_count "
            "FROM sessions s WHERE s.key_id = ? ORDER BY s.updated_at DESC",
            (key_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def delete_session(session_id: str, key_id: str) -> bool:
    with connection(immediate=True) as conn:
        cursor = conn.execute(
            "DELETE FROM sessions WHERE id = ? AND key_id = ?",
            (session_id, key_id),
        )
    return cursor.rowcount > 0


def append_exchange(
    session_id: str,
    key_id: str,
    user_message: str,
    assistant_message: str,
    findings: list[Finding] | None = None,
    answer_source: Literal["readme", "code"] = "code",
    question: str | None = None,
) -> None:
    """Persist one user message and the final assistant response, then trim to the limit."""
    settings = get_settings()
    with connection(immediate=True) as conn:
        now = int(time.time())
        row = conn.execute(
            "SELECT updated_at FROM sessions WHERE id = ? AND key_id = ?",
            (session_id, key_id),
        ).fetchone()
        if row is None:
            raise FileNotFoundError("Session not found")
        if _is_expired(int(row["updated_at"]), now):
            raise SessionExpiredError("Session expired")
        seq = conn.execute(
            "SELECT COALESCE(MAX(seq), 0) FROM messages WHERE session_id = ?",
            (session_id,),
        ).fetchone()[0]
        for offset, (role, content) in enumerate(
            (("user", user_message), ("assistant", assistant_message)), start=1
        ):
            message = conn.execute(
                "INSERT INTO messages (session_id, seq, role, content, created_at, "
                "answer_source, question) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    session_id,
                    seq + offset,
                    role,
                    content,
                    now,
                    answer_source if role == "assistant" else None,
                    question if role == "assistant" else None,
                ),
            )
            if role == "assistant" and findings:
                conn.execute(
                    "INSERT INTO answer_findings VALUES (?, ?)",
                    (message.lastrowid, json.dumps([f.model_dump(mode="json") for f in findings])),
                )
        count = conn.execute(
            "SELECT COUNT(*) FROM messages WHERE session_id = ?",
            (session_id,),
        ).fetchone()[0]
        excess = count - settings.max_messages_per_session
        if excess > 0:
            conn.execute(
                "DELETE FROM messages WHERE session_id = ? AND seq IN "
                "(SELECT seq FROM messages WHERE session_id = ? ORDER BY seq ASC LIMIT ?)",
                (session_id, session_id, excess),
            )
        conn.execute(
            "UPDATE sessions SET updated_at = ? WHERE id = ?",
            (now, session_id),
        )


def get_history(
    session_id: str,
    key_id: str,
    max_messages: int | None = None,
    char_cap: int | None = None,
) -> list[tuple[Literal["user", "assistant"], str]]:
    """Return the most recent messages in chronological order, bounded by count and characters."""
    settings = get_settings()
    limit = max_messages if max_messages is not None else settings.history_max_messages
    cap = char_cap if char_cap is not None else settings.history_max_chars
    row = _session_row(session_id, key_id)
    if row is None or _is_expired(int(row["updated_at"]), int(time.time())):
        raise FileNotFoundError("Session not found")
    with connection() as conn:
        rows = conn.execute(
            "SELECT role, content FROM messages WHERE session_id = ? "
            "ORDER BY seq DESC LIMIT ?",
            (session_id, limit),
        ).fetchall()
    history: list[tuple[str, str]] = []
    used = 0
    for row in rows:  # newest first
        content = row["content"]
        if history and used + len(content) > cap:
            break
        history.append((row["role"], content))
        used += len(content)
    history.reverse()
    return history  # type: ignore[return-value]
