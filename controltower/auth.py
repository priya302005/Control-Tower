"""
auth.py - passwords for the people who approve payments.

Only salted PBKDF2 hashes are saved, in approvers.json, which Git ignores.
Set a password with:   python set_password.py CFO
"""
import hashlib
import hmac
import json
import os
import secrets
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.environ.get("CT_APPROVERS", os.path.join(HERE, "approvers.json"))
APPROVERS = ("CFO", "Finance Manager")
ITERATIONS = 600_000
MIN_LENGTH = 8
MAX_FAILS, LOCK_SECONDS = 5, 60
_fails = {}                       # name -> (wrong tries, locked until)


def _load():
    if not os.path.exists(PATH):
        return {}
    with open(PATH) as f:
        return json.load(f)


def _hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS).hex()


def set_password(name, password):
    if name not in APPROVERS:
        raise ValueError("Approver must be one of: " + ", ".join(APPROVERS))
    if len(password) < MIN_LENGTH:
        raise ValueError(f"Use at least {MIN_LENGTH} characters")
    users = _load()
    salt = secrets.token_hex(16)
    users[name] = {"salt": salt, "hash": _hash(password, salt)}
    with open(PATH, "w") as f:
        json.dump(users, f)
    _fails.pop(name, None)


def check(name, password):
    """Returns None if the password is right, otherwise the reason it was refused."""
    if name not in APPROVERS:
        return "Not an authorised approver"
    user = _load().get(name)
    if not user:
        return f"No password set. Run: python set_password.py \"{name}\""
    count, until = _fails.get(name, (0, 0))
    if time.monotonic() < until:
        return "Too many wrong tries. Wait a minute and try again."
    if hmac.compare_digest(_hash(str(password), user["salt"]), user["hash"]):
        _fails.pop(name, None)
        return None
    count += 1
    locked = time.monotonic() + LOCK_SECONDS if count >= MAX_FAILS else 0
    _fails[name] = (0 if locked else count, locked)
    return "Wrong password"
