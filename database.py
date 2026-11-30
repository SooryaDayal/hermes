"""SQLite storage for verified accounts and authentication events."""

import sqlite3
from contextlib import contextmanager
from pathlib import Path


def open_database(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    try:
        connection.row_factory = sqlite3.Row
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY NOT NULL,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                telegram_chat_id INTEGER NOT NULL UNIQUE,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY,
                occurred_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                username TEXT,
                event TEXT NOT NULL
            );
            """
        )
    except sqlite3.Error:
        connection.close()
        raise
    return connection


@contextmanager
def write_transaction(connection: sqlite3.Connection):
    # Reserve the write lock before reading the failure count.
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        yield


def get_user(connection: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    return connection.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()


def create_user(connection, username, salt, password_hash, chat_id) -> bool:
    cursor = connection.execute(
        """
        INSERT INTO users (username, password_salt, password_hash, telegram_chat_id)
        VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING
        """,
        (username, salt, password_hash, chat_id),
    )
    return cursor.rowcount == 1


def set_failure_state(connection, username, attempts, locked_until) -> None:
    connection.execute(
        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?",
        (attempts, locked_until, username),
    )


def audit(connection, username: str | None, event: str) -> None:
    connection.execute(
        "INSERT INTO audit_log (username, event) VALUES (?, ?)", (username, event)
    )
