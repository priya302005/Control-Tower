"""
server.py - serves the Control Tower dashboard, login portal, and RBAC-enforced JSON API.
Uses only the Python standard library (+ cryptography via vault.py).

Run:   python server.py        then open http://127.0.0.1:8000
"""
import json
import os
import socket
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))


def load_env():
    """Reads KEY=value lines from a .env file beside this script. Real environment variables win."""
    path = os.path.join(HERE, ".env")
    if not os.path.exists(path):
        return
    # utf-8-sig: Windows editors often add an invisible mark at the start of the file.
    with open(path, encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


load_env()  # must run before the imports below, which read these settings

import agents         # noqa: E402
import core           # noqa: E402
import data           # noqa: E402
import llm            # noqa: E402
import users          # noqa: E402
import workflows_db   # noqa: E402

LOCK = threading.Lock()
PORT = int(os.environ.get("PORT", "8000"))

ROLE_INFO = {
    "Admin": {
        "title": "System Administrator",
        "summary": "Create users, assign roles, configure system settings, run agents, and oversee all activity.",
        "capabilities": ["Create & manage users", "Assign roles", "System settings & reset", "Run AI & workflows", "View all activity"],
    },
    "Employee": {
        "title": "Staff Member",
        "summary": "Submit leave requests and expense claims, and track your own status and employee profile.",
        "capabilities": ["Submit leave requests", "Submit expense claims", "Track own requests", "View own profile & balances"],
    },
    "HR": {
        "title": "Human Resources",
        "summary": "View employee records, review leave queues, approve or reject leave, and trigger onboarding.",
        "capabilities": ["View employee records", "Approve / reject leave", "Trigger HR onboarding", "View HR memory"],
    },
    "Finance": {
        "title": "Finance Operations",
        "summary": "Verify bills and receipts, settle expenses within limit, and escalate high-value claims to CFO.",
        "capabilities": ["Verify bills & receipts", "Settle within limit", "Escalate > limit to CFO", "View masked payroll & quotes"],
    },
    "CFO": {
        "title": "Chief Financial Officer",
        "summary": "Review financial reports, monitor department budgets, and approve high-value expenses and payments.",
        "capabilities": ["Financial & budget reports", "Approve high-value expenses", "Approve paused agent payments", "Verify Black Box integrity"],
    },
    "Auditor": {
        "title": "System Auditor (Read-Only)",
        "summary": "Inspect tamper-evident Black Box logs, trace user approvals, and detect suspicious or blocked events.",
        "capabilities": ["Read Black Box logs", "Track approvals & trails", "Detect suspicious & 403 events", "Read-only compliance view"],
    },
}


def workflows(role="Admin"):
    items = [
        {"id": k, "title": v["title"], "agent": v["agent"], "params": v["params"]}
        for k, v in agents.WORKFLOWS.items() if not v.get("internal")
    ]
    if role == "HR":
        return [w for w in items if w["id"] == "onboard"]
    if role == "Finance":
        return [w for w in items if w["id"] == "expense"]
    return items


class Server(ThreadingHTTPServer):
    # On Windows, address reuse lets a second server share the port, and an old
    # server can keep answering. Refuse to start instead.
    allow_reuse_address = os.name != "nt"


class Handler(BaseHTTPRequestHandler):
    timeout = 30          # drop connections that stop sending
    def _send(self, code, payload, ctype="application/json", headers=None):
        if isinstance(payload, bytes):
            body = payload
        else:
            body = json.dumps(payload, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass  # keep the terminal quiet

    def _local_host(self):
        return self.headers.get("Host", "").split(":")[0] in ("127.0.0.1", "localhost")

    def _session_token(self):
        for part in self.headers.get("Cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == "ct_session":
                return value
        return ""

    def _current_user(self):
        return users.get_session(self._session_token())

    def _require_roles(self, allowed=None, path=""):
        user = self._current_user()
        if not user:
            self._send(401, {"error": "Please sign in."})
            return None
        if allowed and user["role"] not in allowed:
            actor = f"user:{user['username']} ({user['role']})"
            reason = f"403 Forbidden: role {user['role']} cannot access {path or self.path}"
            core.append_log(None, actor, "rbac.access", {"path": path or self.path, "method": self.command},
                            "DENY", reason)
            self._send(403, {"error": "Forbidden: your role does not have permission for this action."})
            return None
        return user

    def do_GET(self):
        if not self._local_host():
            return self._send(403, {"error": "forbidden host"})
        url = urlparse(self.path)
        path = url.path
        q = parse_qs(url.query)

        if path == "/login":
            with open(os.path.join(HERE, "login.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if path == "/api/auth/status":
            return self._send(200, {"needs_setup": users.user_count() == 0, "roles": list(users.ROLES)})
        if path in ("/", "/index.html"):
            if not self._current_user():
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if path == "/api/me":
            user = self._current_user()
            if not user:
                return self._send(401, {"error": "Please sign in."})
            return self._send(200, {
                **user,
                "role_meta": ROLE_INFO.get(user["role"], {}),
                "all_roles": ROLE_INFO,
            })

        get_roles = {
            "/api/admin/users": ("Admin",),
            "/api/admin/settings": ("Admin",),
            "/api/employee/me": users.ROLES,
            "/api/employee/leave": users.ROLES,
            "/api/employee/expenses": users.ROLES,
            "/api/hr/employees": ("HR", "Admin", "Auditor"),
            "/api/hr/leave": ("HR", "Admin", "Auditor"),
            "/api/finance/expenses": ("Finance", "Admin", "CFO", "Auditor"),
            "/api/finance/summary": ("Finance", "Admin", "CFO", "Auditor"),
            "/api/cfo/reports": ("CFO", "Admin", "Auditor"),
            "/api/cfo/expenses": ("CFO", "Admin", "Auditor"),
            "/api/audit/overview": ("Auditor", "Admin"),
            "/api/agents": ("Admin", "HR", "Finance", "CFO", "Auditor"),
            "/api/workflows": ("Admin", "HR", "Finance"),
            "/api/ai": ("Admin",),
            "/api/tools": ("Admin",),
            "/api/jobs": ("Admin", "HR", "Finance", "CFO", "Auditor"),
            "/api/log": ("Admin", "Auditor"),
            "/api/memory": ("Admin", "HR", "Finance", "Auditor"),
            "/api/integrity": ("Admin", "CFO", "Auditor"),
        }
        if path.startswith("/api/"):
            if path not in get_roles:
                user = self._require_roles(path=path)
                if not user:
                    return
                return self._send(404, {"error": "not found"})
            user = self._require_roles(get_roles[path], path=path)
            if not user:
                return
        else:
            return self._send(404, {"error": "not found"})

        try:
            if path == "/api/admin/users":
                return self._send(200, users.list_users())
            if path == "/api/admin/settings":
                return self._send(200, workflows_db.get_settings())
            if path == "/api/employee/me":
                return self._send(200, workflows_db.get_employee_profile(user))
            if path == "/api/employee/leave":
                return self._send(200, workflows_db.list_leave_requests(username=user["username"]))
            if path == "/api/employee/expenses":
                return self._send(200, workflows_db.list_expenses(username=user["username"]))
            if path == "/api/hr/employees":
                staff = workflows_db.list_hr_employees()
                return self._send(200, staff if user["role"] == "HR" else core.mask(staff))
            if path == "/api/hr/leave":
                return self._send(200, workflows_db.list_leave_requests())
            if path == "/api/finance/expenses":
                return self._send(200, {
                    "approval_limit": workflows_db.get_approval_limit(),
                    "claims": workflows_db.list_expenses(),
                })
            if path == "/api/finance/summary":
                payroll = workflows_db.list_finance_payroll()
                claims = workflows_db.list_expenses()
                return self._send(200, {
                    "approval_limit": workflows_db.get_approval_limit(),
                    "submitted_count": sum(1 for c in claims if c["status"] == "submitted"),
                    "escalated_count": sum(1 for c in claims if c["status"] == "pending_cfo"),
                    "paid_total": round(sum(c["amount"] for c in claims if c["status"] in ("paid", "approved")), 2),
                    "payroll": payroll,
                })
            if path == "/api/cfo/reports":
                return self._send(200, workflows_db.cfo_report())
            if path == "/api/cfo/expenses":
                return self._send(200, workflows_db.list_expenses())
            if path == "/api/audit/overview":
                return self._send(200, workflows_db.audit_overview())
            if path == "/api/agents":
                return self._send(200, core.list_agents())
            if path == "/api/workflows":
                return self._send(200, workflows(user["role"]))
            if path == "/api/ai":
                return self._send(200, llm.info())
            if path == "/api/tools":
                return self._send(200, list(core.TOOLS))
            if path == "/api/jobs":
                return self._send(200, agents.jobs_for_role(user["role"], core.list_jobs(q.get("state", [None])[0])))
            if path == "/api/log":
                jid = q.get("job_id", [None])[0]
                return self._send(200, core.get_log(int(jid) if jid else None))
            if path == "/api/memory":
                mem = core.list_memory()
                if user["role"] == "HR":
                    mem = [m for m in mem if m["team"] == "hr"]
                elif user["role"] == "Finance":
                    mem = [m for m in mem if m["team"] == "finance"]
                return self._send(200, mem)
            if path == "/api/integrity":
                ok, bad = core.verify_chain()
                return self._send(200, {"ok": ok, "bad_row": bad})
            return self._send(404, {"error": "not found"})
        except Exception as e:
            return self._send(500, {"error": str(e)})

    def do_POST(self):
        if not self._local_host() or not self.headers.get("Content-Type", "").startswith("application/json"):
            return self._send(403, {"error": "forbidden"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            if not 0 <= n <= 64_000:
                return self._send(413, {"error": "Request is too large or malformed"})
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                return self._send(400, {"error": "Request body must be a JSON object."})
            path = urlparse(self.path).path

            if path == "/api/auth/setup":
                with LOCK:        # two setups at once must not make two Admins
                    if users.user_count() > 0:
                        return self._send(403, {"error": "Initial setup is already completed."})
                    created = users.create_user(
                        body.get("username", ""),
                        body.get("display_name", ""),
                        "Admin",
                        body.get("password", ""),
                        department=body.get("department", "IT Operations"),
                        employee_id=body.get("employee_id", ""),
                    )
                core.append_log(None, f"user:{created['username']} (Admin)", "auth.setup",
                                {"username": created["username"]}, "ALLOW", "Initial Admin account created")
                token, _ = users.authenticate(created["username"], body.get("password", ""))
                return self._send(200, {"ok": True, "user": created}, headers={
                    "Set-Cookie": f"ct_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={users.SESSION_SECONDS}"
                })

            if path == "/api/login":
                username = str(body.get("username", "")).strip()
                token, error = users.authenticate(username, body.get("password", ""))
                if error:
                    core.append_log(None, f"user:{username or 'unknown'}", "auth.login",
                                    {"username": username}, "DENY", error)
                    return self._send(401, {"error": error})
                user = users.get_session(token)
                core.append_log(None, f"user:{user['username']} ({user['role']})", "auth.login",
                                {"username": user["username"]}, "ALLOW", "User signed in")
                return self._send(200, {"ok": True, "role": user["role"]}, headers={
                    "Set-Cookie": f"ct_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={users.SESSION_SECONDS}"
                })

            if path == "/api/logout":
                token = self._session_token()
                user = users.get_session(token)
                if user:
                    core.append_log(None, f"user:{user['username']} ({user['role']})", "auth.logout",
                                    {}, "ALLOW", "User signed out")
                users.logout(token)
                return self._send(200, {"ok": True}, headers={
                    "Set-Cookie": "ct_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                })

            # Strict RBAC for all mutating endpoints (Auditor is read-only -> always 403).
            post_roles = {
                "/api/admin/users": ("Admin",),
                "/api/admin/users/role": ("Admin",),
                "/api/admin/users/status": ("Admin",),
                "/api/admin/settings": ("Admin",),
                "/api/employee/leave": ("Employee", "Admin", "HR", "Finance", "CFO"),
                "/api/employee/expenses": ("Employee", "Admin", "HR", "Finance", "CFO"),
                "/api/hr/leave/decide": ("HR",),
                "/api/finance/expenses/process": ("Finance",),
                "/api/cfo/expenses/decide": ("CFO",),
                "/api/run": ("Admin", "HR", "Finance"),
                "/api/ask": ("Admin",),
                "/api/call": ("Admin",),
                "/api/approve": ("CFO",),
                "/api/reject": ("CFO",),
                "/api/reset": ("Admin",),
            }
            if path in post_roles:
                user = self._require_roles(post_roles[path], path=path)
                if not user:
                    return
            elif path.startswith("/api/"):
                user = self._require_roles(path=path)
                if not user:
                    return
                return self._send(404, {"error": "not found"})
            else:
                return self._send(404, {"error": "not found"})

            with LOCK:
                if path == "/api/admin/users":
                    created = users.create_user(
                        body.get("username", ""),
                        body.get("display_name", ""),
                        body.get("role", ""),
                        body.get("password", ""),
                        department=body.get("department", "General"),
                        employee_id=body.get("employee_id", ""),
                    )
                    core.append_log(None, f"user:{user['username']} (Admin)", "admin.create_user",
                                    {"username": created["username"], "role": created["role"]},
                                    "ALLOW", f"Created user {created['username']} with role {created['role']}")
                    return self._send(200, created)

                if path == "/api/admin/users/role":
                    updated = users.update_user_role(body["user_id"], body["role"])
                    core.append_log(None, f"user:{user['username']} (Admin)", "admin.assign_role",
                                    {"target_user": updated["username"], "new_role": updated["role"]},
                                    "ALLOW", f"Assigned role {updated['role']} to {updated['username']}")
                    return self._send(200, updated)

                if path == "/api/admin/users/status":
                    updated = users.set_user_active(body["user_id"], bool(body["active"]))
                    core.append_log(None, f"user:{user['username']} (Admin)", "admin.user_status",
                                    {"target_user": updated["username"], "active": bool(updated["active"])},
                                    "ALLOW", f"Updated status for {updated['username']}")
                    return self._send(200, updated)

                if path == "/api/admin/settings":
                    return self._send(200, workflows_db.update_settings(body, user))

                if path == "/api/employee/leave":
                    row = workflows_db.submit_leave(
                        user, body.get("leave_type"), body.get("start_date"),
                        body.get("end_date"), body.get("reason")
                    )
                    agents.review_submission("leave", row["id"], user["username"])
                    return self._send(200, row)

                if path == "/api/employee/expenses":
                    row = workflows_db.submit_expense(
                        user, body.get("category"), body.get("merchant"),
                        body.get("amount"), body.get("bill_ref"), body.get("description")
                    )
                    agents.review_submission("expense", row["id"], user["username"])
                    return self._send(200, row)

                if path == "/api/hr/leave/decide":
                    return self._send(200, workflows_db.decide_leave(
                        user, body["leave_id"], body.get("decision"), body.get("note", "")
                    ))

                if path == "/api/finance/expenses/process":
                    return self._send(200, workflows_db.finance_process_expense(
                        user, body["claim_id"], body.get("action"), body.get("note", "")
                    ))

                if path == "/api/cfo/expenses/decide":
                    return self._send(200, workflows_db.cfo_decide_expense(
                        user, body["claim_id"], body.get("decision"), body.get("note", "")
                    ))

                if path == "/api/run":
                    task = body["task"]
                    if agents.WORKFLOWS.get(task, {}).get("internal"):
                        return self._send(403, {"error": "That check is started by the system when a form is submitted."})
                    if user["role"] == "HR" and task != "onboard":
                        core.append_log(None, f"user:{user['username']} (HR)", "rbac.access",
                                        {"task": task}, "DENY", f"403 Forbidden: HR cannot run workflow {task}")
                        return self._send(403, {"error": "Forbidden: HR can only run the onboarding workflow."})
                    if user["role"] == "Finance" and task != "expense":
                        core.append_log(None, f"user:{user['username']} (Finance)", "rbac.access",
                                        {"task": task}, "DENY", f"403 Forbidden: Finance cannot run workflow {task}")
                        return self._send(403, {"error": "Forbidden: Finance can only run the expense workflow."})
                    params = body.get("params") or {}
                    if task == "expense" and user["employee_id"] and \
                            str(params.get("employee_id", agents.WORKFLOWS[task]["params"]["employee_id"])) == user["employee_id"]:
                        core.append_log(None, f"user:{user['username']} ({user['role']})", "rbac.access",
                                        {"task": task}, "DENY", "Separation of duties: cannot pay yourself")
                        return self._send(403, {"error": "You cannot start a payment to yourself."})
                    core.append_log(None, f"user:{user['username']} ({user['role']})", "run",
                                    {"task": task}, "ALLOW", "Workflow started from the dashboard")
                    return self._send(200, agents.start_job(task, params))

                if path in ("/api/ask", "/api/call"):
                    core.append_log(None, f"user:{user['username']} ({user['role']})", path[5:],
                                    {}, "ALLOW", "Requested from the dashboard")

                if path == "/api/ask":
                    return self._send(200, agents.start_ai_job(body["agent_id"], body["request"]))

                if path == "/api/approve":
                    return self._send(200, agents.approve_job(
                        int(body["job_id"]), body.get("approver", ""), body.get("password", ""),
                        user["username"]
                    ))

                if path == "/api/reject":
                    return self._send(200, agents.reject_job(
                        int(body["job_id"]), body.get("approver", ""), body.get("password", ""),
                        user["username"]
                    ))

                if path == "/api/call":
                    return self._send(200, agents.direct_call(
                        body["agent_id"], body["tool"], body.get("args", {})
                    ))

                if path == "/api/reset":
                    agents.reset(body.get("approver", ""), body.get("password", ""))  # keeps accounts
                    workflows_db.seed_demo_data()
                    return self._send(200, {"ok": True})

            return self._send(404, {"error": "not found"})
        except (KeyError, ValueError) as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:
            return self._send(500, {"error": str(e)})


if __name__ == "__main__":
    core.setup()
    users.setup()
    workflows_db.seed_demo_data()
    agents.start_worker()
    try:
        server = Server(("127.0.0.1", PORT), Handler)
    except OSError:
        raise SystemExit(f"Port {PORT} is already in use. Stop the other server first.")
    print(f"Control Tower dashboard: http://127.0.0.1:{PORT}   (Ctrl+C to stop)")
    server.serve_forever()
