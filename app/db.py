"""SQLite schema, seed data, and connection helpers for OWASP Dojo.

The lab deliberately keeps two separate databases: ``dojo_vulnerable.db`` for
the intentionally broken build and ``dojo_hardened.db`` for the fixed build.
Both files are gitignored. Tests can redirect storage with ``DOJO_DB``.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app, g
from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent.parent

# Paths already initialised in this process. Keeps the first-request schema
# setup cheap without touching the database on every request.
_initialized_paths: set[str] = set()

SCHEMA_VULNERABLE = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id)
);
"""

SCHEMA_HARDENED = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id)
);
"""

# Fake credentials only. The API key is intentionally invented and worthless.
SEED_USERS = (
    (1, "alice", "password123"),
    (2, "bob", "password123"),
)

SEED_NOTES = (
    (1, 1, "Standup notes", "Alice's standup notes — ship the release on Friday."),
    (2, 2, "API key", "Bob's API key: sk-test-4f9a2c7e (fake, do not use)."),
)


def get_db_path(mode: str) -> Path:
    """Return the database path for a mode, honouring the DOJO_DB override."""

    override = os.environ.get("DOJO_DB")
    if override:
        return Path(override).expanduser().resolve()
    return (BASE_DIR / f"dojo_{mode}.db").resolve()


def _connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _seed(connection: sqlite3.Connection, mode: str) -> None:
    """Insert the fake users and notes if the database is empty."""

    existing = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing:
        return

    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    if mode == "vulnerable":
        # Deliberately bad: plaintext passwords (OWASP A02).
        connection.executemany(
            "INSERT INTO users (id, username, password) VALUES (?, ?, ?)",
            SEED_USERS,
        )
    else:
        connection.executemany(
            "INSERT INTO users (id, username, password_hash) VALUES (?, ?, ?)",
            ((user_id, username, generate_password_hash(password)) for user_id, username, password in SEED_USERS),
        )

    connection.executemany(
        "INSERT INTO notes (id, user_id, title, body, created_at) VALUES (?, ?, ?, ?, ?)",
        ((note_id, user_id, title, body, now) for note_id, user_id, title, body in SEED_NOTES),
    )
    connection.commit()


def _initialize(connection: sqlite3.Connection, mode: str, path_key: str) -> None:
    schema = SCHEMA_VULNERABLE if mode == "vulnerable" else SCHEMA_HARDENED
    connection.executescript(schema)
    _seed(connection, mode)
    _initialized_paths.add(path_key)


def get_db() -> sqlite3.Connection:
    """Return the request-scoped database connection, initialising it once."""

    if "db" not in g:
        mode = current_app.config.get("MODE", "hardened")
        path = get_db_path(mode)
        connection = _connect(path)
        g.db = connection

        path_key = str(path)
        if path_key not in _initialized_paths:
            _initialize(connection, mode, path_key)

    return g.db


def close_db(_exception: BaseException | None = None) -> None:
    """Close the request-scoped connection, if one exists."""

    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_app(app) -> None:
    """Register database teardown with a Flask application."""

    app.teardown_appcontext(close_db)
