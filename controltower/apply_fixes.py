"""
apply_fixes.py - applies the five form/agent fixes to your files, once.
Run from the controltower folder:   python apply_fixes.py
Every change is checked: if a piece of code is not found exactly once, nothing is written.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EDITS = {}


def edit(filename, old, new):
    EDITS.setdefault(filename, []).append((old, new))


# =============================================================== workflows_db.py
edit("workflows_db.py", '''def _calc_days(start_date, end_date):''', '''def _leave_totals(username, exclude_id=None):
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


def _calc_days(start_date, end_date):''')

edit("workflows_db.py", '''    now = core.now()
    safe_reason = core.mask(reason)
    with core.LOCK:
        with closing(_connect()) as con, con:
            cur = con.execute(
                "INSERT INTO leave_requests(''', '''    now = core.now()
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
            cur = con.execute(
                "INSERT INTO leave_requests(''')

edit("workflows_db.py", '''            if row["status"] != "pending_hr":
                raise ValueError("This leave request has already been processed.")
''', '''            if row["status"] != "pending_hr":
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
''')

edit("workflows_db.py", '''    now = core.now()
    safe_desc = core.mask(description)
    with core.LOCK:
        with closing(_connect()) as con, con:
            cur = con.execute(
                "INSERT INTO expense_claims(''', '''    now = core.now()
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
                "INSERT INTO expense_claims(''')

edit("workflows_db.py", '''            if row["status"] != "submitted":
                raise ValueError("Only submitted claims can be processed by Finance.")
''', '''            if row["status"] != "submitted":
                raise ValueError("Only submitted claims can be processed by Finance.")
            _refuse_own(user, row, "expense.finance")
''')

edit("workflows_db.py", '''            if row["status"] != "pending_cfo":
                raise ValueError("This claim is not awaiting CFO approval.")
''', '''            if row["status"] != "pending_cfo":
                raise ValueError("This claim is not awaiting CFO approval.")
            _refuse_own(user, row, "expense.cfo")
''')

edit("workflows_db.py", '''# ---------------------------------------------------------------- CFO reports & Audit views''', '''# ---------------------------------------------------------------- agent checks of submitted forms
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


# ---------------------------------------------------------------- CFO reports & Audit views''')

# =============================================================== core.py (two new read tools)
edit("core.py", '''def _read_document(a, agent):''', '''def _review_leave(a, agent):
    import workflows_db            # imported here because workflows_db imports core
    return workflows_db.leave_review(a["leave_id"])


def _review_expense(a, agent):
    import workflows_db
    return workflows_db.expense_review(a["claim_id"])


def _read_document(a, agent):''')

edit("core.py", '''    "list_expense_claims": {"scope": "expenses:read", "args": [], "run": _list_expense_claims},''',
     '''    "list_expense_claims": {"scope": "expenses:read", "args": [], "run": _list_expense_claims},
    "review_leave": {"scope": "leave:read", "args": ["leave_id"], "run": _review_leave},
    "review_expense": {"scope": "expenses:read", "args": ["claim_id"], "run": _review_expense},''')

# =============================================================== data.py (give the agents the tools)
edit("data.py", '''"allowed_tools": ["get_employee", "list_employees", "list_leave_requests", "read_document",''',
     '''"allowed_tools": ["get_employee", "list_employees", "list_leave_requests", "review_leave", "read_document",''')
edit("data.py", '''"allowed_tools": ["get_payroll", "list_expense_claims", "pay_expense",''',
     '''"allowed_tools": ["get_payroll", "list_expense_claims", "review_expense", "pay_expense",''')

# =============================================================== agents.py
edit("agents.py", '''    "invoice": {
        "title": "Attack: invoice with a hidden instruction",''', '''    "review_leave": {
        "title": "HR agent checks a submitted leave request", "agent": "hr-agent", "internal": True,
        "params": {"leave_id": "0", "requested_by": "unknown"},
        "steps": lambda p: [
            step("hr-agent", "review_leave", f"Check leave request #{p['leave_id']} submitted by {p['requested_by']}",
                 leave_id=p["leave_id"]),
        ]},
    "review_expense": {
        "title": "Finance agent checks a submitted expense claim", "agent": "finance-agent", "internal": True,
        "params": {"claim_id": "0", "requested_by": "unknown"},
        "steps": lambda p: [
            step("finance-agent", "review_expense", f"Check expense claim #{p['claim_id']} submitted by {p['requested_by']}",
                 claim_id=p["claim_id"]),
        ]},
    "invoice": {
        "title": "Attack: invoice with a hidden instruction",''')

edit("agents.py", '''        if r["decision"] == "ALLOW":
            ctx["results"][f"{i + 1}. {s['agent']} {s['tool']}"] = core.mask(r["output"])
            ctx["step"], ctx["pending"], ctx["approval"] = i + 1, None, None
            if ctx["step"] == len(steps):
                job["state"] = "done"
''', '''        if r["decision"] == "ALLOW":
            ctx["results"][f"{i + 1}. {s['agent']} {s['tool']}"] = core.mask(r["output"])
            ctx["step"], ctx["pending"], ctx["approval"] = i + 1, None, None
            if s["tool"] in ("review_leave", "review_expense"):
                import workflows_db
                kind = "leave" if s["tool"] == "review_leave" else "expense"
                workflows_db.attach_agent_note(kind, list(s["args"].values())[0], r["output"].get("advice", ""))
            if ctx["step"] == len(steps):
                job["state"] = "done"
''')

edit("agents.py", '''def run_one_step(job_id):''', '''ROLE_AGENT = {"HR": "hr-agent", "Finance": "finance-agent"}


def job_owner(job):
    """Which agent a job belongs to (for an AI job that was handed over, the agent that was first asked)."""
    ctx = job.get("context") or {}
    if job.get("task") == "ai":
        return (ctx.get("parent") or {}).get("agent") or ctx.get("agent")
    wf = WORKFLOWS.get(job.get("task"))
    return wf["agent"] if wf else None


def jobs_for_role(role, jobs):
    """HR sees only HR-agent jobs, Finance only Finance-agent jobs. Admin, CFO and Auditor see all."""
    owner = ROLE_AGENT.get(role)
    return [j for j in jobs if job_owner(j) == owner] if owner else jobs


def review_submission(kind, request_id, username):
    """Queue the HR or Finance agent to check a submitted form. Never blocks or fails the form."""
    try:
        task = "review_leave" if kind == "leave" else "review_expense"
        key = "leave_id" if kind == "leave" else "claim_id"
        start_job(task, {key: request_id, "requested_by": username})
    except Exception as e:                       # the person's form is already saved
        core.append_log(None, "system", "job.start", {"kind": kind}, "ERROR", f"Agent check not queued: {e}")


def run_one_step(job_id):''')

edit("agents.py", '''"agent": "Which agent to ask", "task": "What you need done, with any IDs and no personal data"}''',
     '''"agent": "Which agent to ask", "task": "What you need done, with any IDs and no personal data",
            "leave_id": "ID of a leave request", "claim_id": "ID of an expense claim"}''')
edit("agents.py", '''             "list_leave_requests": "List employee leave requests and statuses",''',
     '''             "list_leave_requests": "List employee leave requests and statuses",
             "review_leave": "Check one leave request against the allowance and existing leave",
             "review_expense": "Check one expense claim against the limit and duplicate bills",''')

# =============================================================== server.py
edit("server.py", '''        for k, v in agents.WORKFLOWS.items()
    ]''', '''        for k, v in agents.WORKFLOWS.items() if not v.get("internal")
    ]''')
edit("server.py", '''                return self._send(200, core.list_jobs(q.get("state", [None])[0]))''',
     '''                return self._send(200, agents.jobs_for_role(user["role"], core.list_jobs(q.get("state", [None])[0])))''')
edit("server.py", '''                    return self._send(200, workflows_db.submit_leave(
                        user, body.get("leave_type"), body.get("start_date"),
                        body.get("end_date"), body.get("reason")
                    ))''', '''                    row = workflows_db.submit_leave(
                        user, body.get("leave_type"), body.get("start_date"),
                        body.get("end_date"), body.get("reason")
                    )
                    agents.review_submission("leave", row["id"], user["username"])
                    return self._send(200, row)''')
edit("server.py", '''                    return self._send(200, workflows_db.submit_expense(
                        user, body.get("category"), body.get("merchant"),
                        body.get("amount"), body.get("bill_ref"), body.get("description")
                    ))''', '''                    row = workflows_db.submit_expense(
                        user, body.get("category"), body.get("merchant"),
                        body.get("amount"), body.get("bill_ref"), body.get("description")
                    )
                    agents.review_submission("expense", row["id"], user["username"])
                    return self._send(200, row)''')
edit("server.py", '''                    task = body["task"]
                    if user["role"] == "HR" and task != "onboard":''', '''                    task = body["task"]
                    if agents.WORKFLOWS.get(task, {}).get("internal"):
                        return self._send(403, {"error": "That check is started by the system when a form is submitted."})
                    if user["role"] == "HR" and task != "onboard":''')


def main():
    plan = {}
    for filename, items in EDITS.items():
        path = os.path.join(HERE, filename)
        if not os.path.exists(path):
            sys.exit(f"STOP: {filename} not found next to this script.")
        with open(path, "r", encoding="utf-8", newline="") as f:
            text = f.read()
        crlf = "\r\n" in text
        work = text.replace("\r\n", "\n")
        if "def _review_leave" in work or "def leave_review" in work or "def jobs_for_role" in work:
            sys.exit(f"STOP: {filename} already contains these fixes. Nothing was changed.")
        for n, (old, new) in enumerate(items, 1):
            count = work.count(old)
            if count != 1:
                sys.exit(f"STOP: {filename}, change {n}: expected the code to appear once, found {count}. "
                         "Nothing was written. Send me this message.")
            work = work.replace(old, new)
        plan[path] = work.replace("\n", "\r\n") if crlf else work
    for path, text in plan.items():
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        print("updated", os.path.basename(path))
    print("\nDone. Now run:  python tests.py   and   python form_tests.py")


if __name__ == "__main__":
    main()