import sqlite3
import time
from contextlib import contextmanager

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials (
    credential_id TEXT PRIMARY KEY,      -- base64url credential id
    user_id INTEGER NOT NULL REFERENCES users(id),
    public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    device_type TEXT,
    backed_up INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

-- Deliberately minimal table for the "weak" magic-link comparator.
-- No expiry column, no "used" enforcement column used at auth time.
CREATE TABLE IF NOT EXISTS magic_links (
    token TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""


@contextmanager
def get_conn():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(SCHEMA)


# --- users -------------------------------------------------------------

def get_user_by_username(username: str):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()


def get_or_create_user(username: str, display_name: str | None = None):
    user = get_user_by_username(username)
    if user:
        return user
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO users (username, display_name) VALUES (?, ?)",
            (username, display_name or username),
        )
    return get_user_by_username(username)


# --- credentials ---------------------------------------------------------

def add_credential(
    credential_id: str,
    user_id: int,
    public_key: bytes,
    sign_count: int,
    device_type: str,
    backed_up: bool,
) -> None:
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO credentials
               (credential_id, user_id, public_key, sign_count, device_type, backed_up, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (credential_id, user_id, public_key, sign_count, device_type, int(backed_up), time.time()),
        )


def get_credentials_for_user(user_id: int):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM credentials WHERE user_id = ?", (user_id,)
        ).fetchall()


def get_credential(credential_id: str):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM credentials WHERE credential_id = ?", (credential_id,)
        ).fetchone()


def update_sign_count(credential_id: str, new_sign_count: int) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE credentials SET sign_count = ? WHERE credential_id = ?",
            (new_sign_count, credential_id),
        )


# --- weak magic links ----------------------------------------------------
# Intentionally NOT expiry-checked or single-use-enforced at read time --
# that gap is the point of the comparator. See weak_routes.py for the
# annotated list of vulnerabilities this enables.

def create_magic_link(token: str, username: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO magic_links (token, username, created_at) VALUES (?, ?, ?)",
            (token, username, time.time()),
        )


def get_magic_link(token: str):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM magic_links WHERE token = ?", (token,)
        ).fetchone()
