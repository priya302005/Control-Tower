"""RBAC workflows, system settings, financial reporting, and audit views for Control Tower."""
import math
import os
import sqlite3
from contextlib import closing
from datetime import datetime

import core
import data

HERE = os.path.dirname(os.path.abspath(__file__))

LEAVE_TYPES = ("Annual", "Sick", "Casual", "WFH")
EXPENSE_CATEGORIES = ("Travel", "Software", "Equipment", "Meals", "Vendor")
DEFAULT_SETTINGS = {
    "approval_limit": "50000",
    "monthly_budget": "500000",
    "annual_leave_allowance": "24",
}
DEPARTMENT_BUDGETS = {
    "Engineering": 200000,
    "Finance": 120000,
    "Design": 90000,
    "People": 60000,
    "General": 80000,
}


def db_path():
    return os.environ.get("CT_DB", os.path.join(HERE, "controltower.db"))


def _connect():
    con = sqlite3.connect(db_path(), timeout=10)
    con.row_factory = sqlite3.Row
    return con


def _actor(user):
    return f"user:{user['username']} ({user['role']})"


def setup():
    with core.LOCK:
        with closing(_connect()) as con, con:
            con.execute("""CREATE TABLE IF NOT EXISTS leave_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_username TEXT NOT NULL,
                employee_name TEXT NOT NULL,
                employee_id TEXT NOT NULL DEFAULT '',
                department TEXT NOT NULL DEFAULT 'General',
                leave_type TEXT NOT NULL,
                start_date TEXT NOT NULL,
                end_date TEXT NOT NULL,
                days INTEGER NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending_hr',
                reviewed_by TEXT NOT NULL DEFAULT '',
                review_note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""")
            con.execute("""CREATE TABLE IF NOT EXISTS expense_claims (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_username TEXT NOT NULL,
                employee_name TEXT NOT NULL,
                employee_id TEXT NOT NULL DEFAULT '',
                department TEXT NOT NULL DEFAULT 'General',
                category TEXT NOT NULL,
                merchant TEXT NOT NULL,
                amount REAL NOT NULL,
                bill_ref TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'submitted',
                finance_by TEXT NOT NULL DEFAULT '',
                finance_note TEXT NOT NULL DEFAULT '',
                cfo_by TEXT NOT NULL DEFAULT '',
                cfo_note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""")
            con.execute("""CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT 'system'
            )""")
            now = core.now()
            for k, v in DEFAULT_SETTINGS.items():
                con.execute(
                    "INSERT OR IGNORE INTO settings(key, value, updated_at, updated_by) VALUES(?,?,?,?)",
                    (k, v, now, "system"),
                )


def seed_demo_data():
    """Ensure operational tables and default settings exist without inserting fake sample records."""
    setup()


# ---------------------------------------------------------------- settings
def get_settings():
    setup()
    with closing(_connect()) as con:
        rows = con.execute("SELECT key, value, updated_at, updated_by FROM settings ORDER BY key").fetchall()
    return {r["key"]: r["value"] for r in rows}


def get_approval_limit():
    setup()
    return float(core._approval_limit())


def update_settings(updates, user):
    setup()
    allowed_keys = set(DEFAULT_SETTINGS)
    clean = {}
    for k, v in (updates or {}).items():
        if k not in allowed_keys:
            raise ValueError(f"Unknown setting: {k}")
        val = str(v).strip()
        try:
            num = float(val)
        except ValueError:
            raise ValueError(f"{k} must be a number") from None
        if not math.isfinite(num) or num <= 0:
            raise ValueError(f"{k} must be a positive number")
        if k == "approval_limit" and num < 1000:
            raise ValueError("approval_limit must be at least 1000")
        if k == "annual_leave_allowance" and not num.is_integer():
            raise ValueError("annual_leave_allowance must be a whole number of days")
        clean[k] = str(int(num)) if num.is_integer() else str(num)
    if not clean:
        raise ValueError("No valid settings provided.")
    now = core.now()
    with core.LOCK:
        with closing(_connect()) as con, con:
            for k, v in clean.items():
                con.execute(
                    "INSERT OR REPLACE INTO settings(key, value, updated_at, updated_by) VALUES(?,?,?,?)",
                    (k, v, now, user["username"]),
                )
        core.append_log(None, _actor(user), "admin.settings", clean, "ALLOW", "System settings updated")
    return get_settings()


# ---------------------------------------------------------------- employee info
def _users_table_exists(con):
    return bool(con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'").fetchone())


def _display_emp_id(user_row):
    emp_id = (user_row.get("employee_id") or "").strip()
    return emp_id if emp_id else f"U{int(user_row['id']):03d}"


def get_employee_profile(user):
    setup()
    emp_id = (user.get("employee_id") or "").strip()
    fallback_emp = f"U{int(user['id']):03d}" if user.get("id") else "UNLINKED"
    allowance = int(float(get_settings().get("annual_leave_allowance", "24")))
    with closing(_connect()) as con:
        used_days = con.execute(
            "SELECT COALESCE(SUM(days), 0) FROM leave_requests "
            "WHERE LOWER(employee_username)=LOWER(?) AND status='approved' AND leave_type!='WFH'",
            (user["username"],),
        ).fetchone()[0]
        pending_leaves = con.execute(
            "SELECT COUNT(*) FROM leave_requests WHERE LOWER(employee_username)=LOWER(?) AND status='pending_hr'",
            (user["username"],),
        ).fetchone()[0]
        total_claimed = con.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM expense_claims WHERE LOWER(employee_username)=LOWER(?)",
            (user["username"],),
        ).fetchone()[0]
    return {
        "username": user["username"],
        "display_name": user["display_name"],
        "role": user["role"],
        "department": user.get("department", "General") or "General",
        "employee_id": emp_id or fallback_emp,
        "email": f"{user['username'].lower()}@example.com",
        "leave_allowance": allowance,
        "leave_used": int(used_days),
        "leave_remaining": max(0, allowance - int(used_days)),
        "pending_leave_count": int(pending_leaves),
        "total_expense_claimed": float(total_claimed),
    }


def list_hr_employees():
    setup()
    allowance = int(float(get_settings().get("annual_leave_allowance", "24")))
    with closing(_connect()) as con:
        rows = con.execute(
            "SELECT LOWER(employee_username) AS uname, "
            "SUM(CASE WHEN status='approved' AND leave_type!='WFH' THEN days ELSE 0 END) AS used "
            "FROM leave_requests GROUP BY LOWER(employee_username)"
        ).fetchall()
        used_by_user = {r["uname"]: int(r["used"] or 0) for r in rows if r["uname"]}
        user_rows = []
        if _users_table_exists(con):
            user_rows = [
                dict(r) for r in con.execute(
                    "SELECT id, username, display_name, role, department, employee_id, active "
                    "FROM users ORDER BY id"
                ).fetchall()
            ]
    if user_rows:
        employees = []
        for u in user_rows:
            used = used_by_user.get(u["username"].lower(), 0)
            employees.append({
                "employee_id": _display_emp_id(u),
                "username": u["username"],
                "name": u["display_name"],
                "role": u["role"],
                "department": u["department"] or "General",
                "email": f"{u['username'].lower()}@example.com",
                "active": bool(u["active"]),
                "leave_allowance": allowance,
                "leave_used": used,
                "leave_remaining": max(0, allowance - used),
            })
        return employees
    employees = []
    for emp_id, info in sorted(data.EMPLOYEES.items()):
        employees.append({
            "employee_id": emp_id,
            "name": info["name"],
            "department": info["department"],
            "email": info["email"],
            "phone": core.mask({"phone": info["phone"]})["phone"],
            "leave_allowance": allowance,
            "leave_used": 0,
            "leave_remaining": allowance,
        })
    return employees


def list_finance_payroll():
    """Return masked payroll view built from real user accounts when present."""
    setup()
    with closing(_connect()) as con:
        user_rows = []
        if _users_table_exists(con):
            user_rows = [
                dict(r) for r in con.execute(
                    "SELECT id, username, display_name, role, department, employee_id, active "
                    "FROM users WHERE active=1 ORDER BY id"
                ).fetchall()
            ]
    if user_rows:
        return [
            {
                "employee_id": _display_emp_id(u),
                "username": u["username"],
                "name": u["display_name"],
                "role": u["role"],
                "department": u["department"] or "General",
                "salary": "***",
                "bank_account": "***",
            }
            for u in user_rows
        ]
    return [
        {
            "employee_id": eid,
            "name": data.EMPLOYEES[eid]["name"],
            "department": data.EMPLOYEES[eid]["department"],
            "salary": "***",
            "bank_account": "***",
        }
        for eid in sorted(data.PAYROLL)
    ]


# ---------------------------------------------------------------- leave requests
def _leave_totals(username, exclude_id=None):
    """(allowance, approved_days, waiting_days). Every leave type counts toward the same allowance."""
    allowance = int(float(get_settings().get("annual_leave_allowance", "24")))
    sql = ("SELECT status, COALESCE(SUM(days), 0) FROM leave_requests "
           "WHERE LOWER(employee_username)=LOWER(?) AND status IN ('approved','pending_hr')")
    params = [username]
    if exclude_id is not None:
        sql += " AND id != ?"
        params.append(int(exclude_id))
    with closing(_connect()) as con:
        rows = dict(con.execute(sql + " GROUP BY status", params).fetchall())
    return allowance, int(rows.get("approved", 0)), int(rows.get("pending_hr", 0))


def _refuse_own(user, row, tool):
    """Segregation of duties: nobody decides their own request."""
    if str(row["employee_username"]).lower() == str(user["username"]).lower():
        core.append_log(None, _actor(user), tool, {"request_id": row["id"]}, "DENY",
                        "Segregation of duties: nobody can decide their own request")
        raise ValueError("You cannot approve, settle or reject your own request. Another person must decide it.")


def _calc_days(start_date, end_date):
    try:
        s = datetime.strptime(str(start_date).strip(), "%Y-%m-%d").date()
        e = datetime.strptime(str(end_date).strip(), "%Y-%m-%d").date()
    except ValueError:
        raise ValueError("Dates must use YYYY-MM-DD format.") from None
    if e < s:
        raise ValueError("End date cannot be earlier than start date.")
    days = (e - s).days + 1
    if days > 60:
        raise ValueError("Single leave request cannot exceed 60 days.")
    return str(s), str(e), days


def submit_leave(user, leave_type, start_date, end_date, reason):
    setup()
    leave_type = str(leave_type or "").strip()
    reason = str(reason or "").strip()
    if leave_type not in LEAVE_TYPES:
        raise ValueError("Leave type must be one of: " + ", ".join(LEAVE_TYPES))
    if not reason or len(reason) > 400:
        raise ValueError("Provide a reason (1-400 characters).")
    start_str, end_str, days = _calc_days(start_date, end_date)
    if core.find_injection(reason):
        core.append_log(None, _actor(user), "leave.submit", {"leave_type": leave_type},
                        "BLOCKED", "Shield: hidden instruction found in leave reason")
        raise ValueError("Shield blocked request: suspicious instruction detected.")
    now = core.now()
    safe_reason = core.mask(reason)
    with core.LOCK:
        allowance, approved, waiting = _leave_totals(user["username"])
        remaining = allowance - approved - waiting
        if days > remaining:
            core.append_log(None, _actor(user), "leave.submit", {"type": leave_type, "days": days},
                            "BLOCKED", f"Leave allowance: asked {days} day(s), only {max(0, remaining)} left")
            raise ValueError(
                f"Not enough leave: you asked for {days} day(s) but only {max(0, remaining)} remain "
                f"(allowance {allowance}, approved {approved}, waiting {waiting}).")
        with closing(_connect()) as con, con:
            mine = "FROM leave_requests WHERE employee_username=? AND status!='rejected' "
            if con.execute("SELECT 1 " + mine + "AND start_date<=? AND end_date>=?",
                           (user["username"], end_str, start_str)).fetchone():
                raise ValueError("You already have a request covering these dates.")
            cur = con.execute(
                "INSERT INTO leave_requests(employee_username, employee_name, employee_id, department, "
                "leave_type, start_date, end_date, days, reason, status, created_at, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,'pending_hr',?,?)",
                (user["username"], user["display_name"], user.get("employee_id", ""),
                 user.get("department", "General"), leave_type, start_str, end_str, days,
                 safe_reason, now, now),
            )
            req_id = cur.lastrowid
            row = dict(con.execute("SELECT * FROM leave_requests WHERE id=?", (req_id,)).fetchone())
        core.append_log(None, _actor(user), "leave.submit",
                        {"leave_id": req_id, "type": leave_type, "days": days},
                        "PENDING", "Leave request submitted for HR review", reasoning=safe_reason)
    return row


def list_leave_requests(username=None):
    setup()
    with closing(_connect()) as con:
        if username:
            rows = con.execute(
                "SELECT * FROM leave_requests WHERE employee_username=? ORDER BY id DESC",
                (username,),
            ).fetchall()
        else:
            rows = con.execute("SELECT * FROM leave_requests ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


def decide_leave(user, leave_id, decision, note=""):
    setup()
    decision = str(decision or "").strip().lower()
    if decision not in ("approved", "rejected"):
        raise ValueError("Decision must be 'approved' or 'rejected'.")
    note = core.mask(str(note or "").strip()[:300])
    if core.find_injection(note):
        raise ValueError("Shield blocked note: suspicious instruction detected.")
    now = core.now()
    with core.LOCK:
        with closing(_connect()) as con, con:
            row = con.execute("SELECT * FROM leave_requests WHERE id=?", (int(leave_id),)).fetchone()
            if not row:
                raise ValueError("Leave request not found.")
            if row["status"] != "pending_hr":
                raise ValueError("This leave request has already been processed.")
            _refuse_own(user, row, "leave.decide")
            if decision == "approved":
                allowance, approved, _ = _leave_totals(row["employee_username"], exclude_id=row["id"])
                if approved + int(row["days"]) > allowance:
                    core.append_log(None, _actor(user), "leave.decide", {"leave_id": int(leave_id)}, "BLOCKED",
                                    "Leave allowance would be exceeded; request must be rejected")
                    raise ValueError(
                        f"Cannot approve: {row['days']} day(s) would take the employee past the "
                        f"{allowance}-day allowance ({approved} already approved). Reject it instead.")
            con.execute(
                "UPDATE leave_requests SET status=?, reviewed_by=?, review_note=?, updated_at=? WHERE id=?",
                (decision, user["username"], note, now, int(leave_id)),
            )
            updated = dict(con.execute("SELECT * FROM leave_requests WHERE id=?", (int(leave_id),)).fetchone())
        core.append_log(
            None, _actor(user), "leave.decide",
            {"leave_id": int(leave_id), "employee": row["employee_username"], "days": row["days"]},
            "APPROVED" if decision == "approved" else "REJECTED",
            f"HR {decision} leave request #{leave_id}",
            reasoning=note or f"Reviewed by {user['username']}",
        )
    return updated


# ---------------------------------------------------------------- expense claims
def submit_expense(user, category, merchant, amount, bill_ref, description):
    setup()
    category = str(category or "").strip()
    merchant = str(merchant or "").strip()
    bill_ref = str(bill_ref or "").strip()
    description = str(description or "").strip()
    if category not in EXPENSE_CATEGORIES:
        raise ValueError("Category must be one of: " + ", ".join(EXPENSE_CATEGORIES))
    if not merchant or len(merchant) > 120:
        raise ValueError("Enter a valid merchant or vendor name.")
    if not bill_ref or len(bill_ref) > 80:
        raise ValueError("Provide a bill or receipt reference (e.g. BILL-1042).")
    if not description or len(description) > 400:
        raise ValueError("Provide a short expense description.")
    try:
        amt = float(amount)
    except (TypeError, ValueError):
        raise ValueError("Amount must be a valid number.") from None
    if not math.isfinite(amt) or amt < 1 or amt > 10_000_000:
        raise ValueError("Amount must be between 1 and 10,000,000.")
    if core.find_injection({"merchant": merchant, "bill_ref": bill_ref, "description": description}):
        core.append_log(None, _actor(user), "expense.submit", {"merchant": merchant, "amount": amt},
                        "BLOCKED", "Shield: hidden instruction found in expense claim")
        raise ValueError("Shield blocked claim: suspicious instruction detected.")
    now = core.now()
    safe_desc = core.mask(description)
    with core.LOCK:
        with closing(_connect()) as con, con:
            dup = con.execute(
                "SELECT id, status FROM expense_claims WHERE LOWER(TRIM(merchant))=LOWER(?) "
                "AND LOWER(TRIM(bill_ref))=LOWER(?) AND status != 'rejected' LIMIT 1",
                (merchant, bill_ref)).fetchone()
            if dup:
                core.append_log(None, _actor(user), "expense.submit", {"merchant": merchant, "bill_ref": bill_ref},
                                "BLOCKED", f"Duplicate bill: already claimed in claim #{dup['id']}")
                raise ValueError(
                    f"This bill was already claimed (claim #{dup['id']}, status {dup['status']}). "
                    "A bill can be claimed again only if the earlier claim was rejected.")
            cur = con.execute(
                "INSERT INTO expense_claims(employee_username, employee_name, employee_id, department, "
                "category, merchant, amount, bill_ref, description, status, created_at, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,'submitted',?,?)",
                (user["username"], user["display_name"], user.get("employee_id", ""),
                 user.get("department", "General"), category, merchant, round(amt, 2), bill_ref,
                 safe_desc, now, now),
            )
            claim_id = cur.lastrowid
            row = dict(con.execute("SELECT * FROM expense_claims WHERE id=?", (claim_id,)).fetchone())
        core.append_log(
            None, _actor(user), "expense.submit",
            {"claim_id": claim_id, "category": category, "amount": round(amt, 2), "bill_ref": bill_ref},
            "PENDING", "Expense claim submitted for Finance verification", reasoning=safe_desc,
        )
    return row


def list_expenses(username=None, status=None):
    setup()
    clauses, params = [], []
    if username:
        clauses.append("employee_username=?")
        params.append(username)
    if status:
        clauses.append("status=?")
        params.append(status)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with closing(_connect()) as con:
        rows = con.execute(f"SELECT * FROM expense_claims{where} ORDER BY id DESC", params).fetchall()
    return [dict(r) for r in rows]


def finance_process_expense(user, claim_id, action, note=""):
    """Finance verifies bills: can settle <= approval_limit, escalate > limit to CFO, or reject."""
    setup()
    action = str(action or "").strip().lower()
    if action not in ("process", "escalate", "reject"):
        raise ValueError("Action must be 'process', 'escalate', or 'reject'.")
    note = core.mask(str(note or "").strip()[:300])
    if core.find_injection(note):
        core.append_log(None, _actor(user), "expense.finance", {"claim_id": int(claim_id)},
                        "BLOCKED", "Shield: hidden instruction found in finance note")
        raise ValueError("Shield blocked note: suspicious instruction detected.")
    limit = get_approval_limit()
    now = core.now()
    with core.LOCK:
        with closing(_connect()) as con, con:
            row = con.execute("SELECT * FROM expense_claims WHERE id=?", (int(claim_id),)).fetchone()
            if not row:
                raise ValueError("Expense claim not found.")
            if row["status"] != "submitted":
                raise ValueError("Only submitted claims can be processed by Finance.")
            _refuse_own(user, row, "expense.finance")
            if action == "process" and float(row["amount"]) > limit:
                raise ValueError(
                    f"Amount exceeds Finance limit (INR {int(limit):,}). Escalate to CFO for approval."
                )
            new_status = {"process": "paid", "escalate": "pending_cfo", "reject": "rejected"}[action]
            con.execute(
                "UPDATE expense_claims SET status=?, finance_by=?, finance_note=?, updated_at=? WHERE id=?",
                (new_status, user["username"], note, now, int(claim_id)),
            )
            updated = dict(con.execute("SELECT * FROM expense_claims WHERE id=?", (int(claim_id),)).fetchone())
        decision = {"process": "ALLOW", "escalate": "PENDING", "reject": "REJECTED"}[action]
        reason = {
            "process": f"Finance verified bill {row['bill_ref']} and settled claim #{claim_id}",
            "escalate": f"Finance verified bill {row['bill_ref']} and escalated claim #{claim_id} to CFO",
            "reject": f"Finance rejected expense claim #{claim_id}",
        }[action]
        core.append_log(
            None, _actor(user), "expense.finance",
            {"claim_id": int(claim_id), "amount": row["amount"], "bill_ref": row["bill_ref"], "action": action},
            decision, reason, reasoning=note or f"Processed by {user['username']}",
        )
    return updated


def cfo_decide_expense(user, claim_id, decision, note=""):
    setup()
    decision = str(decision or "").strip().lower()
    if decision not in ("approved", "rejected"):
        raise ValueError("Decision must be 'approved' or 'rejected'.")
    note = core.mask(str(note or "").strip()[:300])
    if core.find_injection(note):
        core.append_log(None, _actor(user), "expense.cfo", {"claim_id": int(claim_id)},
                        "BLOCKED", "Shield: hidden instruction found in CFO note")
        raise ValueError("Shield blocked note: suspicious instruction detected.")
    now = core.now()
    with core.LOCK:
        with closing(_connect()) as con, con:
            row = con.execute("SELECT * FROM expense_claims WHERE id=?", (int(claim_id),)).fetchone()
            if not row:
                raise ValueError("Expense claim not found.")
            if row["status"] != "pending_cfo":
                raise ValueError("This claim is not awaiting CFO approval.")
            _refuse_own(user, row, "expense.cfo")
            con.execute(
                "UPDATE expense_claims SET status=?, cfo_by=?, cfo_note=?, updated_at=? WHERE id=?",
                (decision, user["username"], note, now, int(claim_id)),
            )
            updated = dict(con.execute("SELECT * FROM expense_claims WHERE id=?", (int(claim_id),)).fetchone())
        core.append_log(
            None, _actor(user), "expense.cfo",
            {"claim_id": int(claim_id), "amount": row["amount"], "employee": row["employee_username"]},
            "APPROVED" if decision == "approved" else "REJECTED",
            f"CFO {decision} high-value expense claim #{claim_id}",
            reasoning=note or f"Reviewed by {user['username']}",
        )
    return updated


# ---------------------------------------------------------------- agent checks of submitted forms
AGENT_NOTE = "[Agent check: "


def leave_review(leave_id):
    """Facts and advice the HR agent gives about a leave request. People still decide."""
    setup()
    with closing(_connect()) as con:
        row = con.execute("SELECT * FROM leave_requests WHERE id=?", (int(leave_id),)).fetchone()
        if not row:
            raise ValueError("No such leave request")
        overlap = con.execute(
            "SELECT COUNT(*) FROM leave_requests WHERE LOWER(employee_username)=LOWER(?) AND status='approved' "
            "AND id != ? AND start_date <= ? AND end_date >= ?",
            (row["employee_username"], row["id"], row["end_date"], row["start_date"])).fetchone()[0]
    allowance, approved, waiting = _leave_totals(row["employee_username"], exclude_id=row["id"])
    left = allowance - approved - waiting - int(row["days"])
    advice = (f"{row['days']} day(s) of {row['leave_type']} leave; {max(0, left)} of {allowance} days would remain. "
              + ("It overlaps leave that is already approved. " if overlap else "No overlap with approved leave. ")
              + ("Within the allowance." if left >= 0 else "Over the allowance: should be rejected."))
    return {"leave_id": row["id"], "days": row["days"], "remaining_after": left, "overlap": bool(overlap),
            "advice": advice}


def expense_review(claim_id):
    """Facts and advice the Finance agent gives about an expense claim. People still decide."""
    setup()
    with closing(_connect()) as con:
        row = con.execute("SELECT * FROM expense_claims WHERE id=?", (int(claim_id),)).fetchone()
        if not row:
            raise ValueError("No such expense claim")
        same = con.execute(
            "SELECT COUNT(*) FROM expense_claims WHERE LOWER(TRIM(merchant))=LOWER(?) AND LOWER(TRIM(bill_ref))=LOWER(?) "
            "AND status != 'rejected' AND id != ?", (row["merchant"], row["bill_ref"], row["id"])).fetchone()[0]
    limit = get_approval_limit()
    amount = float(row["amount"])
    advice = (f"INR {amount:,.0f} for {row['category']}. "
              + (f"Over the Finance limit of INR {int(limit):,}: needs the CFO. " if amount > limit
                 else f"Within the Finance limit of INR {int(limit):,}. ")
              + ("Bill reference seen before: check for a duplicate." if same
                 else f"Bill {row['bill_ref']} not seen before."))
    return {"claim_id": row["id"], "amount": amount, "needs_cfo": amount > limit, "duplicate": bool(same),
            "advice": advice}


def attach_agent_note(kind, request_id, advice):
    """Append the agent's advice to the request text (once). It never changes the status."""
    table, column = {"leave": ("leave_requests", "reason"), "expense": ("expense_claims", "description")}[kind]
    note = AGENT_NOTE + core.mask(str(advice))[:300] + "]"
    with core.LOCK:
        with closing(_connect()) as con, con:
            row = con.execute(f"SELECT {column} FROM {table} WHERE id=?", (int(request_id),)).fetchone()
            if row and AGENT_NOTE not in row[0]:
                con.execute(f"UPDATE {table} SET {column}=? WHERE id=?", (row[0] + " " + note, int(request_id)))


# ---------------------------------------------------------------- CFO reports & Audit views
def cfo_report():
    setup()
    claims = list_expenses()
    settings = get_settings()
    monthly_budget = float(settings.get("monthly_budget", "500000"))
    approval_limit = get_approval_limit()
    approved_statuses = {"approved", "paid"}
    approved_total = sum(c["amount"] for c in claims if c["status"] in approved_statuses)
    pending_cfo_total = sum(c["amount"] for c in claims if c["status"] == "pending_cfo")
    submitted_total = sum(c["amount"] for c in claims if c["status"] == "submitted")
    dept_names = list(DEPARTMENT_BUDGETS)
    with closing(_connect()) as con:
        if _users_table_exists(con):
            for r in con.execute("SELECT DISTINCT department FROM users").fetchall():
                if r["department"] and r["department"] not in dept_names:
                    dept_names.append(r["department"])
    for c in claims:
        if c["department"] and c["department"] not in dept_names:
            dept_names.append(c["department"])
    by_dept = {}
    for dept in dept_names:
        budget = DEPARTMENT_BUDGETS.get(dept, 80000)
        spent = sum(c["amount"] for c in claims if c["department"] == dept and c["status"] in approved_statuses)
        pending = sum(c["amount"] for c in claims if c["department"] == dept and c["status"] in ("submitted", "pending_cfo"))
        by_dept[dept] = {"department": dept, "budget": budget, "spent": spent, "pending": pending}
    by_category = {}
    for c in claims:
        if c["status"] in approved_statuses or c["status"] == "pending_cfo":
            by_category[c["category"]] = by_category.get(c["category"], 0.0) + c["amount"]
    return {
        "approval_limit": approval_limit,
        "monthly_budget": monthly_budget,
        "approved_spend": round(approved_total, 2),
        "pending_cfo_exposure": round(pending_cfo_total, 2),
        "awaiting_finance_total": round(submitted_total, 2),
        "utilization_pct": round(min(100.0, (approved_total / monthly_budget) * 100.0), 1) if monthly_budget else 0.0,
        "departments": list(by_dept.values()),
        "categories": [{"category": k, "amount": v} for k, v in sorted(by_category.items())],
    }


def audit_overview():
    setup()
    logs = core.get_log()
    ok, bad_row = core.verify_chain()
    leaves = list_leave_requests()
    expenses = list_expenses()
    suspicious = [
        e for e in logs
        if e["decision"] in ("BLOCKED", "DENY", "ERROR")
        or (e["tool"] == "rbac.access")
    ]
    approvals = [
        e for e in logs
        if e["decision"] in ("APPROVED", "REJECTED", "PENDING")
        or e["tool"] in ("leave.decide", "expense.cfo", "expense.finance")
    ]
    return {
        "integrity": {"ok": ok, "bad_row": bad_row},
        "total_events": len(logs),
        "suspicious_count": len(suspicious),
        "approval_events_count": len(approvals),
        "leave_summary": {
            "total": len(leaves),
            "pending": sum(1 for l in leaves if l["status"] == "pending_hr"),
            "approved": sum(1 for l in leaves if l["status"] == "approved"),
            "rejected": sum(1 for l in leaves if l["status"] == "rejected"),
        },
        "expense_summary": {
            "total": len(expenses),
            "pending_finance": sum(1 for x in expenses if x["status"] == "submitted"),
            "pending_cfo": sum(1 for x in expenses if x["status"] == "pending_cfo"),
            "approved_or_paid": sum(1 for x in expenses if x["status"] in ("approved", "paid")),
            "rejected": sum(1 for x in expenses if x["status"] == "rejected"),
        },
        "suspicious": list(reversed(suspicious))[:50],
        "approvals": list(reversed(approvals))[:50],
        "leaves": leaves,
        "expenses": expenses,
    }
