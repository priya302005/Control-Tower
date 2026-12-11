"""Human user authentication for Control Tower.

Accounts are created explicitly with create_user.py. Passwords are stored as
PBKDF2 hashes; sessions are held in memory and expire when the server restarts.
"""
import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import time

DB_PATH = os.environ.get("CT_DB", os.path.join(os.path.dirname(__file__), "controltower.db"))
ITERATIONS = 600_000
MIN_PASSWORD_LENGTH = 8
ROLES = ("Admin", "Employee", "HR", "Finance", "CFO", "Auditor")
MAX_FAILS, LOCK_SECONDS = 5, 60
_lock = threading.RLock()
_failures = {}
_sessions = {}
SESSION_SECONDS = 8 * 60 * 60


def _connect():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    return con


def setup():
    with _connect() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")


def _hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                               bytes.fromhex(salt), ITERATIONS).hex()


def count():
    with _connect() as con:
        return con.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def create_user(username, display_name, role, password):
    username = str(username).strip()
    display_name = str(display_name).strip()
    if not username or len(username) > 80 or not display_name or len(display_name) > 120:
        raise ValueError("Enter a valid username and display name.")
    # Accept "admin" or "cfo" as well as "Admin" or "CFO".
    role = next((r for r in ROLES if r.lower() == str(role).strip().lower()), role)
    if role not in ROLES:
        raise ValueError("Role must be one of: " + ", ".join(ROLES))
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must contain at least {MIN_PASSWORD_LENGTH} characters.")
    salt = secrets.token_hex(16)
    digest = _hash(password, salt)
    setup()
    try:
        with _connect() as con:
            con.execute("INSERT INTO users(username, display_name, role, salt, password_hash) VALUES(?,?,?,?,?)",
                        (username, display_name, role, salt, digest))
    except sqlite3.IntegrityError:
        raise ValueError("That username already exists.") from None


def authenticate(username, password):
    username = str(username).strip()
    with _lock:
        count, until = _failures.get(username.lower(), (0, 0))
        if time.monotonic() < until:
            return None, "Too many wrong attempts. Wait one minute."
        setup()
        with _connect() as con:
            row = con.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
        salt = row["salt"] if row else "00" * 16
        actual = _hash(str(password), salt)
        expected = row["password_hash"] if row else "0" * 64
        if row and hmac.compare_digest(actual, expected):
            _failures.pop(username.lower(), None)
            token = secrets.token_urlsafe(32)
            _sessions[token] = (row["id"], time.monotonic() + SESSION_SECONDS)
            return token, None
        count += 1
        locked_until = time.monotonic() + LOCK_SECONDS if count >= MAX_FAILS else 0
        _failures[username.lower()] = (0 if locked_until else count, locked_until)
        return None, "Invalid username or password."


def get_session(token):
    if not token:
        return None
    with _lock:
        entry = _sessions.get(token)
        if not entry:
            return None
        user_id, expires = entry
        if time.monotonic() >= expires:
            _sessions.pop(token, None)
            return None
        with _connect() as con:
            row = con.execute("SELECT id, username, display_name, role FROM users WHERE id=?",
                              (user_id,)).fetchone()
        return dict(row) if row else None


def logout(token):
    if token:
        with _lock:
            _sessions.pop(token, None)
