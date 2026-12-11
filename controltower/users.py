"""Human user authentication and role store for Control Tower.

Accounts are created via Admin UI, initial first-run setup, or create_user.py.
Passwords are stored as PBKDF2-SHA256 hashes; sessions are held in memory.
"""
import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import time
from contextlib import closing

HERE = os.path.dirname(os.path.abspath(__file__))
ITERATIONS = 600_000
MIN_PASSWORD_LENGTH = 8
ROLES = ("Admin", "Employee", "HR", "Finance", "CFO", "Auditor")
MAX_FAILS, LOCK_SECONDS = 5, 60
_lock = threading.RLock()
_failures = {}
_sessions = {}
SESSION_SECONDS = 8 * 60 * 60


def db_path():
    return os.environ.get("CT_DB", os.path.join(HERE, "controltower.db"))


def _connect():
    con = sqlite3.connect(db_path(), timeout=10)
    con.row_factory = sqlite3.Row
    return con


def setup():
    with closing(_connect()) as con, con:
        con.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL,
            department TEXT NOT NULL DEFAULT 'General',
            employee_id TEXT NOT NULL DEFAULT '',
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        cols = {r["name"] for r in con.execute("PRAGMA table_info(users)").fetchall()}
        if "department" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN department TEXT NOT NULL DEFAULT 'General'")
        if "employee_id" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN employee_id TEXT NOT NULL DEFAULT ''")
        if "active" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN active INTEGER NOT NULL DEFAULT 1")


def _hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), ITERATIONS
    ).hex()


def user_count():
    setup()
    with closing(_connect()) as con:
        return con.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def create_user(username, display_name, role, password, department="General", employee_id=""):
    username = str(username).strip()
    display_name = str(display_name).strip()
    department = str(department or "General").strip()[:60] or "General"
    employee_id = str(employee_id or "").strip().upper()[:20]
    if not username or len(username) > 80 or not display_name or len(display_name) > 120:
        raise ValueError("Enter a valid username and display name.")
    if role not in ROLES:
        raise ValueError("Role must be one of: " + ", ".join(ROLES))
    if len(str(password)) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must contain at least {MIN_PASSWORD_LENGTH} characters.")
    salt = secrets.token_hex(16)
    digest = _hash(str(password), salt)
    setup()
    try:
        with closing(_connect()) as con, con:
            cur = con.execute(
                "INSERT INTO users(username, display_name, role, department, employee_id, salt, password_hash) "
                "VALUES(?,?,?,?,?,?,?)",
                (username, display_name, role, department, employee_id, salt, digest),
            )
            row = con.execute(
                "SELECT id, username, display_name, role, department, employee_id, active, created_at "
                "FROM users WHERE id=?",
                (cur.lastrowid,),
            ).fetchone()
            return dict(row)
    except sqlite3.IntegrityError:
        raise ValueError("That username already exists.") from None


def list_users():
    setup()
    with closing(_connect()) as con:
        rows = con.execute(
            "SELECT id, username, display_name, role, department, employee_id, active, created_at "
            "FROM users ORDER BY id"
        ).fetchall()
    return [dict(r) for r in rows]


def _keep_one_admin(con, user_id):
    """Refuse a change that would leave nobody able to manage accounts."""
    admins = [r["id"] for r in con.execute("SELECT id FROM users WHERE role='Admin' AND active=1")]
    if admins == [int(user_id)]:
        raise ValueError("This is the only active Admin. Create another Admin first.")


def update_user_role(user_id, role):
    if role not in ROLES:
        raise ValueError("Role must be one of: " + ", ".join(ROLES))
    setup()
    with closing(_connect()) as con, con:
        if role != "Admin":
            _keep_one_admin(con, user_id)
        cur = con.execute("UPDATE users SET role=? WHERE id=?", (role, int(user_id)))
        if cur.rowcount == 0:
            raise ValueError("User not found.")
        row = con.execute(
            "SELECT id, username, display_name, role, department, employee_id, active, created_at "
            "FROM users WHERE id=?",
            (int(user_id),),
        ).fetchone()
        return dict(row)


def set_user_active(user_id, active):
    setup()
    with closing(_connect()) as con, con:
        if not active:
            _keep_one_admin(con, user_id)
        cur = con.execute("UPDATE users SET active=? WHERE id=?", (1 if active else 0, int(user_id)))
        if cur.rowcount == 0:
            raise ValueError("User not found.")
        if not active:
            with _lock:
                for tok, (uid, _) in list(_sessions.items()):
                    if uid == int(user_id):
                        _sessions.pop(tok, None)
        row = con.execute(
            "SELECT id, username, display_name, role, department, employee_id, active, created_at "
            "FROM users WHERE id=?",
            (int(user_id),),
        ).fetchone()
        return dict(row)


def authenticate(username, password):
    username = str(username).strip()
    with _lock:
        count, until = _failures.get(username.lower(), (0, 0))
        if time.monotonic() < until:
            return None, "Too many wrong attempts. Wait one minute."
        setup()
        with closing(_connect()) as con:
            row = con.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
        salt = row["salt"] if row else "00" * 16
        actual = _hash(str(password), salt)
        expected = row["password_hash"] if row else "0" * 64
        if row and hmac.compare_digest(actual, expected):
            if not row["active"]:
                return None, "Account is disabled. Contact your administrator."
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
        setup()
        with closing(_connect()) as con:
            row = con.execute(
                "SELECT id, username, display_name, role, department, employee_id, active "
                "FROM users WHERE id=?",
                (user_id,),
            ).fetchone()
        if not row or not row["active"]:
            _sessions.pop(token, None)
            return None
        return dict(row)


def logout(token):
    if token:
        with _lock:
            _sessions.pop(token, None)
