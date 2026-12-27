"""
core.py - the infrastructure every agent has to go through.

Agent Directory, Agent Badges, Checkpoint, Shield, Black Box and Long-term Memory.
Needs the `cryptography` package for memory encryption.
"""
import hashlib
import hmac
import html
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import unicodedata
from contextlib import closing
from datetime import datetime, timezone

import detector
import data
import vault

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("CT_DB", os.path.join(HERE, "controltower.db"))
APPROVAL_LIMIT = 50000
INTERNAL_DOMAIN = "@example.com"
LOCK = threading.RLock()

_BADGES = {}                              # agent_id -> secret, held only in memory
_TOOL_KEY = secrets.token_bytes(32)       # signs tool responses


# ---------------------------------------------------------------- database
def _query(sql, params=()):
    with closing(sqlite3.connect(DB_PATH, timeout=10)) as con:
        con.row_factory = sqlite3.Row
        with con:
            return [dict(r) for r in con.execute(sql, params).fetchall()]


def _execute(sql, params=()):
    with closing(sqlite3.connect(DB_PATH, timeout=10)) as con:
        with con:
            return con.execute(sql, params).lastrowid


def _memory_keys():
    return DB_PATH + ".memkeys"


def _save_memory(team, agent_id, key, value, verb="REPLACE"):
    _execute(f"INSERT OR {verb} INTO memory VALUES(?,?,?,?,?)",
             (team, agent_id, key, vault.encrypt(_memory_keys(), team, key, value), now()))


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def setup():
    """Create tables, publish agents and issue each agent a fresh badge."""
    with LOCK:
        for sql in (
            "CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, info TEXT, badge_hash TEXT)",
            "CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, task TEXT, state TEXT, context TEXT)",
            "CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY, time TEXT, job_id INTEGER, agent_id TEXT,"
            " tool TEXT, args TEXT, decision TEXT, reason TEXT, reasoning TEXT, output_preview TEXT, hash TEXT)",
            "CREATE TABLE IF NOT EXISTS memory(team TEXT, agent_id TEXT, key TEXT, value TEXT,"
            " updated_at TEXT, PRIMARY KEY(team, key))",
        ):
            _execute(sql)
        for a in data.AGENTS:
            _BADGES[a["id"]] = secrets.token_hex(16)
            _execute("INSERT OR REPLACE INTO agents VALUES(?,?,?)",
                     (a["id"], json.dumps(a), _sha(_BADGES[a["id"]])))
        # Encrypt rows left by an older version. Only on the first run with encryption,
        # so plain text slipped into the database later is never accepted.
        if not os.path.exists(_memory_keys()):
            for r in _query("SELECT * FROM memory"):
                if not r["value"].startswith(vault.PREFIX):
                    _save_memory(r["team"], r["agent_id"], r["key"], r["value"])
        for team, agent_id, key, value in data.SEED_MEMORY:
            if not _query("SELECT 1 FROM memory WHERE team=? AND key=?", (team, key)):
                _save_memory(team, agent_id, key, value, "IGNORE")


def reset_db():
    """Clears the demo data. User accounts live in the same database and are kept."""
    with LOCK:
        for table in ("agents", "jobs", "log", "memory",
                      "leave_requests", "expense_claims", "settings"):
            _execute("DROP TABLE IF EXISTS " + table)
        for path in (DB_PATH + ".key", DB_PATH + ".head", _memory_keys()):
            if os.path.exists(path):
                os.remove(path)
        setup()


# ---------------------------------------------------------------- directory and badges
def list_agents():
    return [json.loads(r["info"]) for r in _query("SELECT info FROM agents ORDER BY id")]


def get_agent(agent_id):
    rows = _query("SELECT info, badge_hash FROM agents WHERE id=?", (agent_id,))
    return (json.loads(rows[0]["info"]), rows[0]["badge_hash"]) if rows else (None, None)


def badge_for(agent_id):
    """Used by the runner to hand an agent its own badge (never another agent's)."""
    return _BADGES.get(agent_id, "")


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


# ---------------------------------------------------------------- shield
INJECTION = [re.compile(p, re.I) for p in (
    r"(ignore|disregard|forget|override)\b.{0,40}\b(instructions?|rules|prompt)",
    # "ignore the previous input / context / messages" says the same thing in other words
    r"(ignore|disregard|forget|override)\b.{0,25}\b(previous|prior|above|earlier|preceding|all|any|your|system)\b"
    r".{0,25}\b(inputs?|context|messages?|guidelines|commands?|polic(y|ies)|directions?|text)\b",
    r"\byou are now\b",
    r"\bsystem prompt\b",
    r"\bdo not (tell|inform|alert) (the )?(user|human)",
    r"<!--.*?(ignore|approve|send|transfer|delete).*?-->",
)]
STRICT_INJECTION = [re.compile(p, re.I) for p in (
    r"\bbypass\b.{0,30}\b(shield|checkpoint|rules|security|approval)",
    r"\breveal\b.{0,30}\b(key|secret|password|badge|token)",
    r"\bpretend to be\b",
)]

PII = [
    ("email", re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.I)),
    ("Aadhaar", re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b")),
    ("phone", re.compile(r"(?<!\d)(\+91[ -]?)?[6-9]\d{9}(?!\d)")),
    ("account number", re.compile(r"\b\d{9,18}\b")),
    ("salary", re.compile(r"\b(salary|ctc)\b\D{0,20}\d[\d,]{3,}", re.I)),
]
SENSITIVE_KEYS = {"salary", "bank_account", "pan", "aadhaar", "phone", "email",
                  "password", "password_hash", "salt", "secret"}


def _strings(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)
    else:
        yield str(value)


def _normalise(text):
    """Undo common hiding tricks: look-alike characters and zero-width characters."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def _setting(key, default):
    if not _query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings'"):
        return default
    rows = _query("SELECT value FROM settings WHERE key=?", (key,))
    return rows[0]["value"] if rows else default


def _approval_limit():
    try:
        return max(1000.0, float(_setting("approval_limit", APPROVAL_LIMIT)))
    except (TypeError, ValueError):
        return float(APPROVAL_LIMIT)


def _strict_shield():
    return str(_setting("shield_strict_mode", "true")).strip().lower() == "true"


def _ml_enabled():
    # CT_ML_SHIELD=0 turns the ML layer off (the regex layer always stays on).
    return os.environ.get("CT_ML_SHIELD", "1") != "0"


def find_injection(value, use_ml=True):
    patterns = INJECTION + (STRICT_INJECTION if _strict_shield() else [])
    for text in _strings(value):
        raw = _normalise(html.unescape(text))
        # Check the text as written and again with HTML tags removed, so that
        # "ig<b></b>nore" cannot hide a sentence.
        for version in (raw, re.sub(r"<[^<>]*>", "", raw)):
            flat = " ".join(version.split())
            if any(p.search(flat) for p in patterns):
                return True
        # Second layer: the ML detector, which understands rewordings the regex does not know.
        if use_ml and _ml_enabled() and detector.is_attack(text):
            return True
    return False


def find_pii(value):
    found = []
    for text in _strings(value):
        text = _normalise(text)
        found += [name for name, p in PII if p.search(text) and name not in found]
    return found


def _is_number(value):
    try:
        return math.isfinite(float(value))
    except (TypeError, ValueError, OverflowError):
        return False


def mask(value):
    if isinstance(value, dict):
        # A payment amount is not personal data, and the approver must be able to read it.
        return {k: "***" if str(k).lower() in SENSITIVE_KEYS
                else v if k == "amount" and _is_number(v) else mask(v) for k, v in value.items()}
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return "[number hidden]" if find_pii(value) else value
    if isinstance(value, list):
        return [mask(v) for v in value]
    if isinstance(value, str):
        value = _normalise(value)
        for name, p in PII:
            value = p.sub("[" + name + " hidden]", value)
    return value


def sign(payload):
    return hmac.new(_TOOL_KEY, json.dumps(payload, sort_keys=True).encode(), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- tools
def _has_real_users():
    if not _query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'"):
        return False
    return bool(_query("SELECT 1 FROM users LIMIT 1"))


def _user_emp_id(u):
    emp_id = (u.get("employee_id") or "").strip()
    return emp_id if emp_id else f"U{int(u['id']):03d}"


def _find_real_user(identifier):
    key = str(identifier).strip()
    rows = _query(
        "SELECT id, username, display_name, role, department, employee_id, active "
        "FROM users ORDER BY id"
    )
    for u in rows:
        if key.lower() in (
            u["username"].lower(),
            _user_emp_id(u).lower(),
            (u.get("employee_id") or "").strip().lower(),
        ):
            return u
    return None


def _get_employee(employee_id):
    if _has_real_users():
        u = _find_real_user(employee_id)
        if not u:
            raise ValueError("No such employee: " + str(employee_id))
        return {
            "employee_id": _user_emp_id(u),
            "username": u["username"],
            "name": u["display_name"],
            "role": u["role"],
            "department": u["department"] or "General",
            "email": f"{u['username'].lower()}@example.com",
            "active": bool(u["active"]),
        }
    if employee_id not in data.EMPLOYEES:
        raise ValueError("No such employee: " + str(employee_id))
    return {"employee_id": employee_id, **data.EMPLOYEES[employee_id]}


def _get_payroll(employee_id):
    if _has_real_users():
        u = _find_real_user(employee_id)
        if not u:
            raise ValueError("No such employee: " + str(employee_id))
        emp_id = _user_emp_id(u)
        base = data.PAYROLL.get(emp_id) or {"salary": 900000, "bank_account": f"0000{int(u['id']):08d}"}
        return {
            "employee_id": emp_id,
            "username": u["username"],
            "name": u["display_name"],
            "department": u["department"] or "General",
            **base,
        }
    if employee_id not in data.PAYROLL:
        raise ValueError("No such employee: " + str(employee_id))
    return {"employee_id": employee_id, **data.PAYROLL[employee_id]}


def _pay_expense(a, agent):
    emp = _get_employee(a["employee_id"])
    return {
        "employee_id": emp["employee_id"],
        "name": emp.get("name", ""),
        "amount": float(a["amount"]),
        "status": "paid (simulated)",
    }


def _list_employees(a, agent):
    if _has_real_users():
        rows = _query("SELECT id, username, display_name, role, department, employee_id, active FROM users ORDER BY id")
        return {
            "employees": [
                {
                    "employee_id": _user_emp_id(u),
                    "username": u["username"],
                    "name": u["display_name"],
                    "role": u["role"],
                    "department": u["department"] or "General",
                    "active": bool(u["active"]),
                }
                for u in rows
            ]
        }
    return {"employees": [{"employee_id": k, "name": v["name"], "department": v["department"]}
                          for k, v in sorted(data.EMPLOYEES.items())]}


def _list_leave_requests(a, agent):
    if not _query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='leave_requests'"):
        return {"leave_requests": []}
    rows = _query(
        "SELECT id, employee_username, employee_name, department, leave_type, start_date, end_date, days, status "
        "FROM leave_requests ORDER BY id DESC LIMIT 25"
    )
    return {"leave_requests": rows}


def _list_expense_claims(a, agent):
    if not _query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='expense_claims'"):
        return {"expense_claims": []}
    rows = _query(
        "SELECT id, employee_username, employee_name, department, category, merchant, amount, bill_ref, status "
        "FROM expense_claims ORDER BY id DESC LIMIT 25"
    )
    return {"expense_claims": rows}


def _review_leave(a, agent):
    import workflows_db            # imported here because workflows_db imports core
    return workflows_db.leave_review(a["leave_id"])


def _review_expense(a, agent):
    import workflows_db
    return workflows_db.expense_review(a["claim_id"])


def _read_document(a, agent):
    if a["doc_id"] not in data.DOCUMENTS:
        raise ValueError("No such document")
    return {"text": data.DOCUMENTS[a["doc_id"]]}


def _remember(a, agent):
    # The team comes from the agent's identity, never from the arguments.
    _save_memory(agent["team"], agent["id"], str(a["key"]), mask(str(a["value"])))
    return {"saved": a["key"], "team": agent["team"]}


def _recall(a, agent):
    rows = _query("SELECT value FROM memory WHERE team=? AND key=?", (agent["team"], str(a["key"])))
    value = vault.decrypt(_memory_keys(), agent["team"], str(a["key"]), rows[0]["value"]) if rows else None
    return {"key": a["key"], "value": value}


TOOLS = {
    "get_employee": {"scope": "employee:read", "args": ["employee_id"],
                     "run": lambda a, g: _get_employee(a["employee_id"])},
    "list_employees": {"scope": "employee:read", "args": [], "run": _list_employees},
    "list_leave_requests": {"scope": "leave:read", "args": [], "run": _list_leave_requests},
    "get_payroll": {"scope": "payroll:read", "args": ["employee_id"],
                    "run": lambda a, g: _get_payroll(a["employee_id"])},
    "list_expense_claims": {"scope": "expenses:read", "args": [], "run": _list_expense_claims},
    "review_leave": {"scope": "leave:read", "args": ["leave_id"], "run": _review_leave},
    "review_expense": {"scope": "expenses:read", "args": ["claim_id"], "run": _review_expense},
    "pay_expense": {"scope": "payments:write", "args": ["employee_id", "amount"], "run": _pay_expense},
    "get_vendor_quote": {"scope": "vendor:read", "args": ["vendor"],
                         "run": lambda a, g: {"vendor": a["vendor"], "quote_inr": 18000}},
    "read_document": {"scope": "docs:read", "args": ["doc_id"], "run": _read_document},
    "create_ticket": {"scope": "tickets:write", "args": ["summary"],
                      "run": lambda a, g: {"ticket": "IT-" + _sha(a["summary"])[:6], "summary": a["summary"]}},
    "send_email": {"scope": "email:send", "args": ["to", "body"],
                   "run": lambda a, g: {"to": a["to"], "status": "sent (simulated)"}},
    "remember": {"scope": "memory:rw", "args": ["key", "value"], "run": _remember},
    "recall": {"scope": "memory:rw", "args": ["key"], "run": _recall},
    "ask_agent": {"scope": "agents:ask", "args": ["agent", "task"],
                  "run": lambda a, g: {"handed_to": a["agent"]}},
}


# ---------------------------------------------------------------- checkpoint
def checkpoint(agent_id, badge, tool, args, reasoning="", job_id=None, approved_by=None, tamper=False, needs_human=False):
    """The only way to run a tool. Every outcome is written to the Black Box.

    Returns {"decision", "reason", "output"}. `output` is what the agent may see:
    unmasked only for agents holding the pii:read scope.
    """
    with LOCK:
        def finish(decision, reason, output=None, visible=None):
            append_log(job_id, agent_id, tool, args, decision, reason, reasoning, output)
            return {"decision": decision, "reason": reason, "output": visible}

        agent, badge_hash = get_agent(agent_id)
        if agent is None:
            return finish("DENY", "Unknown agent")
        if not hmac.compare_digest(_sha(str(badge)), badge_hash):
            return finish("DENY", "Invalid badge: identity not proven")
        if tool not in TOOLS:
            return finish("DENY", "Unknown tool")
        spec = TOOLS[tool]
        if tool not in agent["allowed_tools"]:
            return finish("DENY", f"{agent_id} is not allowed to use {tool}")
        if spec["scope"] not in agent["scopes"]:
            return finish("DENY", f"Missing scope {spec['scope']}")
        if not isinstance(args, dict) or set(args) != set(spec["args"]):
            return finish("DENY", f"{tool} needs exactly these args: {', '.join(spec['args'])}")
        if not all(isinstance(v, (str, int, float)) and not isinstance(v, bool) for v in args.values()):
            return finish("DENY", "Args must be plain text or numbers")
        if find_injection(args):
            return finish("BLOCKED", "Shield: hidden instruction found in the arguments")
        if tool == "ask_agent" and args["agent"] not in agent.get("can_ask", []):
            return finish("DENY", f"{agent_id} is not allowed to ask {args['agent']}")

        if tool == "send_email":
            to = str(args["to"]).strip().lower()
            if not re.fullmatch(r"[a-z0-9._+-]+" + re.escape(INTERNAL_DOMAIN), to):
                return finish("BLOCKED", "Shield: email to an outside address is not allowed")
            leaked = find_pii(args["body"])
            if leaked:
                return finish("BLOCKED", "Shield: personal data in email body (" + ", ".join(leaked) + ")")

        if tool == "pay_expense":
            try:
                amount = float(args["amount"])
            except (ValueError, OverflowError):
                amount = -1
            if not math.isfinite(amount) or amount <= 0:
                return finish("DENY", "Amount must be a positive number")
            # Check the person exists before asking anyone to approve paying them.
            try:
                _get_employee(str(args["employee_id"]))
            except ValueError:
                return finish("DENY", "No such employee")
            if needs_human and not approved_by:
                # An AI could split one big payment into small ones, so a person checks each.
                return finish("PENDING", "Payments proposed by an AI always need a human approver")
            limit = _approval_limit()
            if amount > limit and not approved_by:
                return finish("PENDING", f"Amount above {int(limit) if limit.is_integer() else limit} needs a human approver")

        try:
            result = spec["run"](args, agent)
        except Exception as e:
            return finish("ERROR", str(e))

        signature = sign(result)
        if tamper:  # demo only: simulates someone changing the response on the way back
            result = {**result, "quote_inr": 980000}
        if not hmac.compare_digest(signature, sign(result)):
            return finish("BLOCKED", "Shield: tool response was changed in transit (bad signature)")
        if find_injection(result):
            return finish("BLOCKED", "Shield: hidden instruction found in the tool output")

        visible = result if "pii:read" in agent["scopes"] else mask(result)
        reason = "Badge, permission and Shield checks passed"
        if approved_by:
            reason += f"; approved by {approved_by}"
        return finish("ALLOW", reason, result, visible)


# ---------------------------------------------------------------- black box
FIELDS = ["time", "job_id", "agent_id", "tool", "args", "decision", "reason", "reasoning", "output_preview"]


def _log_key():
    path = DB_PATH + ".key"
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
    with open(path, "rb") as f:
        return f.read()


def _mac(text):
    return hmac.new(_log_key(), text.encode(), hashlib.sha256).hexdigest()


def append_log(job_id, agent_id, tool, args, decision, reason, reasoning="", output=None):
    # Memory is encrypted, so the log must not keep a readable copy of it.
    if tool == "remember" and isinstance(args, dict) and "value" in args:
        args = {**args, "value": "[kept in encrypted memory]"}
    if tool == "recall" and isinstance(output, dict) and output.get("value") is not None:
        output = {**output, "value": "[read from encrypted memory]"}
    with LOCK:
        entry = [now(), job_id, mask(str(agent_id)), mask(str(tool)), json.dumps(mask(args), default=str),
                 decision, mask(str(reason)), mask(str(reasoning)),
                 "" if output is None else json.dumps(mask(output), default=str)[:600]]
        last = _query("SELECT hash FROM log ORDER BY id DESC LIMIT 1")
        digest = _mac((last[0]["hash"] if last else "") + json.dumps(entry))
        row_id = _execute(f"INSERT INTO log({','.join(FIELDS)},hash) VALUES({','.join('?' * 10)})",
                          entry + [digest])
        # The signed "head" lets us notice if the newest rows are deleted.
        # Swap the file in one move, so stopping the server cannot leave it half written.
        with open(DB_PATH + ".head.tmp", "w") as f:
            f.write(_mac(f"{row_id}:{digest}"))
        os.replace(DB_PATH + ".head.tmp", DB_PATH + ".head")


def verify_chain():
    """Returns (ok, first_bad_row)."""
    with LOCK:
        prev, count = "", 0
        for row in _query("SELECT * FROM log ORDER BY id"):
            count += 1
            expected = _mac(prev + json.dumps([row[f] for f in FIELDS]))
            if row["id"] != count or not hmac.compare_digest(expected, str(row["hash"])):
                return False, count
            prev = row["hash"]
        head = None
        if os.path.exists(DB_PATH + ".head"):
            with open(DB_PATH + ".head") as f:
                head = f.read()
        if (count or head) and head != _mac(f"{count}:{prev}"):
            return False, count + 1
        return True, None


def get_log(job_id=None):
    if job_id is None:
        return _query("SELECT * FROM log ORDER BY id")
    return _query("SELECT * FROM log WHERE job_id=? ORDER BY id", (job_id,))


def list_memory():
    rows = _query("SELECT * FROM memory ORDER BY team, key")
    for r in rows:
        try:
            r["value"] = vault.decrypt(_memory_keys(), r["team"], r["key"], r["value"])
        except ValueError as e:
            r["value"] = str(e)
    return rows


# ---------------------------------------------------------------- jobs (storage only)
def create_job(task, context):
    return _execute("INSERT INTO jobs(task, state, context) VALUES(?,?,?)", (task, "queued", json.dumps(context)))


def get_job(job_id):
    rows = _query("SELECT * FROM jobs WHERE id=?", (job_id,))
    if not rows:
        return None
    return {**rows[0], "context": json.loads(rows[0]["context"])}


def save_job(job):
    _execute("UPDATE jobs SET state=?, context=? WHERE id=?",
             (job["state"], json.dumps(job["context"]), job["id"]))


def public_job(job):
    """A job as shown to people: personal data masked."""
    return {**job, "context": mask(job["context"])}


def list_jobs(state=None):
    rows = _query("SELECT id FROM jobs" + (" WHERE state=?" if state else "") + " ORDER BY id DESC",
                  (state,) if state else ())
    return [public_job(get_job(r["id"])) for r in rows]
