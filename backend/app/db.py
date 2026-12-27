"""Single SQLite database shared by authentication, repository ownership and sessions.

Concurrency model: one short-lived connection per operation, WAL journal, foreign keys
enabled, and BEGIN IMMEDIATE for read-modify-write transactions. This is safe for a
single backend instance; do not run multiple workers or replicas against one database
file without moving to a client/server database.
"""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

from app.config import get_settings

SCHEMA = [
    (
        "CREATE TABLE IF NOT EXISTS api_keys ("
        "id TEXT PRIMARY KEY, label TEXT NOT NULL, key_hash TEXT NOT NULL, "
        "created_at INTEGER NOT NULL, revoked_at INTEGER, last_used_at INTEGER)"
    ),
    (
        "CREATE TABLE IF NOT EXISTS usage ("
        "id INTEGER PRIMARY KEY, key_id TEXT NOT NULL, occurred_at INTEGER NOT NULL, "
        "route TEXT NOT NULL, status INTEGER NOT NULL DEFAULT 200)"
    ),
    "CREATE INDEX IF NOT EXISTS usage_window ON usage(key_id, occurred_at)",
    (
        "CREATE TABLE IF NOT EXISTS repo_owners ("
        "repo_id TEXT NOT NULL, key_id TEXT NOT NULL, created_at INTEGER NOT NULL, "
        "PRIMARY KEY (repo_id, key_id), "
        "FOREIGN KEY (key_id) REFERENCES api_keys(id) ON DELETE CASCADE)"
    ),
    "CREATE INDEX IF NOT EXISTS repo_owners_by_key ON repo_owners(key_id, created_at)",
    (
        "CREATE TABLE IF NOT EXISTS sessions ("
        "id TEXT PRIMARY KEY, key_id TEXT NOT NULL, repo_id TEXT NOT NULL, "
        "title TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, "
        "FOREIGN KEY (key_id) REFERENCES api_keys(id) ON DELETE CASCADE)"
    ),
    "CREATE INDEX IF NOT EXISTS sessions_by_owner ON sessions(key_id, updated_at DESC)",
    (
        "CREATE TABLE IF NOT EXISTS messages ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, seq INTEGER NOT NULL, "
        "role TEXT NOT NULL CHECK (role IN ('user', 'assistant')), "
        "content TEXT NOT NULL, created_at INTEGER NOT NULL, "
        "answer_source TEXT, question TEXT, "
        "UNIQUE (session_id, seq), "
        "FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE)"
    ),
    "CREATE INDEX IF NOT EXISTS messages_by_session ON messages(session_id, seq)",
    "CREATE TABLE IF NOT EXISTS answer_findings (message_id INTEGER PRIMARY KEY "
    "REFERENCES messages(id) ON DELETE CASCADE, findings_json TEXT NOT NULL)",
]


def _ensure_schema(connection: sqlite3.Connection) -> None:
    for statement in SCHEMA:
        connection.execute(statement)
    # Additive migration for databases created before ownership/session support.
    columns = {row[1] for row in connection.execute("PRAGMA table_info(api_keys)")}
    if "last_used_at" not in columns:
        connection.execute("ALTER TABLE api_keys ADD COLUMN last_used_at INTEGER")
    message_columns = {row[1] for row in connection.execute("PRAGMA table_info(messages)")}
    for column in ("answer_source", "question"):
        if column not in message_columns:
            connection.execute(f"ALTER TABLE messages ADD COLUMN {column} TEXT")


def connect() -> sqlite3.Connection:
    database = get_settings().db_path
    database.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")
    _ensure_schema(connection)
    return connection


@contextmanager
def connection(immediate: bool = False) -> Iterator[sqlite3.Connection]:
    conn = connect()
    try:
        with conn:
            if immediate:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
    finally:
        conn.close()
