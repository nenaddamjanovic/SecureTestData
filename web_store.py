"""Mala SQLite evidencija korisnika, sesija, obrada i provera."""

import hashlib
import os
import sqlite3
import time
from pathlib import Path


def query(path, sql, parameters=(), one=False):
    # SQL tekst je definisan u aplikaciji; sve vrednosti se vezuju parametrima.
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        cursor = connection.execute(sql, parameters)
        if one:
            row = cursor.fetchone()
            result = dict(row) if row is not None else None
        else:
            result = []
            for row in cursor.fetchall():
                result.append(dict(row))
        connection.commit()
        return result
    finally:
        connection.close()


def initialize_store(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Pravimo novi fajl ekskluzivno; postojeći korisnici se ne prepisuju.
    if not path.exists():
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    connection = sqlite3.connect(path)
    try:
        connection.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','tester')));
        CREATE TABLE IF NOT EXISTS auth_sessions (
            token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
            expires_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS login_attempts (
            identity TEXT PRIMARY KEY, attempts INTEGER NOT NULL, started INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS runs (
            id TEXT PRIMARY KEY, policy TEXT NOT NULL, created_at TEXT NOT NULL,
            students INTEGER NOT NULL, grades INTEGER NOT NULL, duration REAL NOT NULL,
            kind TEXT NOT NULL, source_run TEXT);
        CREATE TABLE IF NOT EXISTS key_events (
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL, action TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS validations (
            id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
            format TEXT NOT NULL, created_at TEXT NOT NULL, result_json TEXT NOT NULL);
        """)
        connection.commit()
    finally:
        connection.close()


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def authenticated_user(path, token):
    if not isinstance(token, str) or not token:
        return None
    return query(path, """SELECT users.id, users.username, users.role
        FROM auth_sessions JOIN users ON users.id = auth_sessions.user_id
        WHERE auth_sessions.token_hash = ? AND auth_sessions.expires_at > ?""",
                 (token_hash(token), int(time.time())), one=True)


def login_blocked(path, identity):
    record = query(path, "SELECT * FROM login_attempts WHERE identity = ?", (identity,), one=True)
    return record is not None and record["attempts"] >= 5 and int(time.time()) - record["started"] < 300


def failed_login(path, identity):
    now = int(time.time())
    record = query(path, "SELECT * FROM login_attempts WHERE identity = ?", (identity,), one=True)
    if record is None or now - record["started"] >= 300:
        query(path, "INSERT OR REPLACE INTO login_attempts VALUES (?, ?, ?)", (identity, 1, now))
    else:
        query(path, "UPDATE login_attempts SET attempts = attempts + 1 WHERE identity = ?", (identity,))
