"""
vault.py - encrypts long-term memory, with a separate key for each team.

Needs one package:  pip install -r requirements.txt
"""
import json
import os
import sys

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:
    sys.exit("Missing package. Run:  pip install -r requirements.txt")

PREFIX = "enc:v1:"


def _keys(path):
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        return json.load(f)


def _team_key(path, team):
    keys = _keys(path)
    if team not in keys:
        keys[team] = Fernet.generate_key().decode()
        with open(path + ".tmp", "w") as f:
            json.dump(keys, f)
        os.replace(path + ".tmp", path)
    return Fernet(keys[team].encode())


def encrypt(path, team, name, value):
    # The memory's name goes inside too, so values cannot be swapped between rows.
    secret = json.dumps([name, value]).encode()
    return PREFIX + _team_key(path, team).encrypt(secret).decode()


def decrypt(path, team, name, stored):
    try:
        if not stored.startswith(PREFIX):
            raise ValueError
        key = Fernet(_keys(path)[team].encode())
        saved_name, value = json.loads(key.decrypt(stored[len(PREFIX):].encode()))
        if saved_name != name:
            raise ValueError
        return value
    except (InvalidToken, KeyError, ValueError):
        raise ValueError("Memory could not be decrypted: wrong key or changed data")
