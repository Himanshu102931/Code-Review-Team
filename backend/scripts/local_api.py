"""Explicit loopback entry point for VS Code. Production starts app.main directly."""

import hashlib
import secrets
import time

from app.config import get_settings
from app.db import connection
from app.main import app


def create_app():
    if get_settings().environment != "development":
        raise RuntimeError("The local entry point requires development mode")
    # Rotate the in-memory credential without losing local session ownership.
    key = secrets.token_urlsafe(32)
    with connection() as conn:
        conn.execute(
            "INSERT INTO api_keys(id, label, key_hash, created_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET key_hash=excluded.key_hash",
            ("local-ui", "VS Code local browser", hashlib.sha256(key.encode()).hexdigest(),
             int(time.time())),
        )
    app.state.local_ui_key = key
    return app
