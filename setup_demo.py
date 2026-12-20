"""Jednokratno priprema lokalnu školsku bazu, tajne i dva demo korisnika."""

import argparse
import getpass
import os
import secrets
import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash
from generate_data import generate_data
from generate_key import generate_key
from init_database import import_source
from database import read_database
from vault import load_cipher
from key_protection import protected_path, read_envelope
from web_store import initialize_store, query

BASE_DIR = Path(__file__).resolve().parent


def write_secret(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(value)


def setup_demo(root=BASE_DIR, count=20, passwords=None):
    root = Path(root)
    source = root / "data" / "original"
    source_db = root / "data" / "source.db"
    key = root / ".secrets" / "token_map.key"
    session_key = root / ".secrets" / "flask_session.key"
    store = root / "instance" / "web.db"
    private = root / "private" / "web"
    if not key.exists() and not protected_path(key).exists():
        # Novi ključ ne sme tiho zameniti izgubljeni ključ postojećih mapa.
        if (root / "private").exists() and any((root / "private").rglob("*.enc")):
            raise ValueError("An encrypted map exists but its key is missing. Restore the original key.")
        generate_key(key)
    if protected_path(key).exists():
        # Setup ne traži lozinku i ne otključava zaštićen ključ.
        read_envelope(protected_path(key))
    else:
        load_cipher(key)
    if not session_key.exists():
        write_secret(session_key, secrets.token_bytes(32))
    if not source_db.exists():
        if not (source / "students.csv").exists() and not (source / "grades.csv").exists():
            generate_data(source, count)
        import_source(source, source_db)
    students, grades = read_database(source_db, "source")
    initialize_store(store)
    # Nova tabela je dodatak: postojeći korisnici, lozinke i obrade ostaju isti.
    query(store, "CREATE TABLE IF NOT EXISTS recovery_events (id INTEGER PRIMARY KEY, run_id TEXT NOT NULL, user_id INTEGER NOT NULL, created_at TEXT NOT NULL, success INTEGER NOT NULL CHECK(success IN (0,1)))")
    credentials = []
    for username, role in [("admin", "admin"), ("tester", "tester")]:
        existing = query(store, "SELECT id FROM users WHERE username = ?", (username,), one=True)
        if existing is None:
            password = passwords[username] if passwords else secrets.token_urlsafe(10)
            query(store, "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                  (username, generate_password_hash(password), role))
            credentials.append((username, password))
    print(f"Ready: {len(students)} students, {len(grades)} grades in data/source.db")
    for username, password in credentials:
        # Jedini prikaz početne lozinke; u SQLite čuvamo samo njen hash.
        print(f"Username: {username}    Password: {password}")
    if not credentials:
        print("Existing users and passwords kept. Use --reset-password if needed.")
    print("Start: python app.py ; open http://127.0.0.1:5000")
    return credentials


def reset_password(root, username):
    store = Path(root) / "instance" / "web.db"
    if not store.exists() or query(store, "SELECT id FROM users WHERE username = ?", (username,), one=True) is None:
        raise ValueError("User does not exist. Run setup_demo.py first.")
    first = getpass.getpass("New password (at least 12 characters): ")
    second = getpass.getpass("Repeat password: ")
    if first != second or len(first) < 12:
        raise ValueError("Passwords must match and contain at least 12 characters.")
    user = query(store, "SELECT id FROM users WHERE username = ?", (username,), one=True)
    query(store, "UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(first), user["id"]))
    query(store, "DELETE FROM auth_sessions WHERE user_id = ?", (user["id"],))
    print("Password updated; previous sessions revoked.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--students", type=int, default=20)
    parser.add_argument("--reset-password", choices=["admin", "tester"])
    args = parser.parse_args()
    try:
        if args.reset_password:
            reset_password(BASE_DIR, args.reset_password)
        else:
            setup_demo(BASE_DIR, args.students)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Setup failed: {error}\n")
