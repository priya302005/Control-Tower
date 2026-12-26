"""Tests for the form rules and the agent checks of submitted forms.
Run:  python form_tests.py
"""
import http.client
import json
import os
import tempfile
import sqlite3
import threading
from contextlib import closing
import unittest
from http.server import ThreadingHTTPServer

TMP = tempfile.mkdtemp()
os.environ["CT_DB"] = os.path.join(TMP, "forms-test.db")
os.environ["CT_APPROVERS"] = os.path.join(TMP, "approvers.json")
os.environ["STEP_DELAY"] = "0"

import agents
import core
import server
import users
import workflows_db

PW = "StrongPass123"


class FormRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        core.setup()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        users._sessions.clear()
        users._failures.clear()
        core.reset_db()
        with closing(sqlite3.connect(users.db_path())) as con, con:
            con.execute("DROP TABLE IF EXISTS users")      # reset keeps accounts; tests start empty
        users.setup()
        workflows_db.setup()
        for name, role, dept in (("admin1", "Admin", "IT"), ("emp1", "Employee", "Sales"), ("hr1", "HR", "People"),
                                 ("fin1", "Finance", "Finance"), ("cfo1", "CFO", "Finance"), ("aud1", "Auditor", "Audit")):
            users.create_user(name, name.title(), role, PW, dept)
        self.cookies = {n: self.login(n) for n in ("admin1", "emp1", "hr1", "fin1", "cfo1", "aud1")}

    def req(self, method, path, body=None, cookie=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": f"127.0.0.1:{self.port}"}
        if cookie:
            headers["Cookie"] = cookie
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body)
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode()
        cookie_out = resp.getheader("Set-Cookie")
        conn.close()
        try:
            return resp.status, json.loads(raw), cookie_out
        except ValueError:
            return resp.status, raw, cookie_out

    def login(self, name):
        st, data, c = self.req("POST", "/api/login", {"username": name, "password": PW})
        self.assertEqual(st, 200, data)
        return c.split(";")[0]

    def as_(self, name, method, path, body=None):
        st, data, _ = self.req(method, path, body, self.cookies[name])
        return st, data

    def leave(self, who, start, end, kind="Annual"):
        return self.as_(who, "POST", "/api/employee/leave",
                        {"leave_type": kind, "start_date": start, "end_date": end, "reason": "Family event"})

    def claim(self, who, amount=5000, merchant="Hotel X", ref="BILL-9"):
        return self.as_(who, "POST", "/api/employee/expenses", {
            "category": "Travel", "merchant": merchant, "amount": amount, "bill_ref": ref, "description": "Client visit"})

    # ---- 1. nobody decides their own request
    def test_nobody_decides_their_own_request(self):
        st, leave = self.leave("hr1", "2027-01-05", "2027-01-06")
        self.assertEqual(st, 200)
        st, err = self.as_("hr1", "POST", "/api/hr/leave/decide", {"leave_id": leave["id"], "decision": "approved"})
        self.assertEqual(st, 400)
        self.assertIn("own request", err["error"])

        st, c = self.claim("fin1", 900, "Cafe", "B-1")
        st, err = self.as_("fin1", "POST", "/api/finance/expenses/process", {"claim_id": c["id"], "action": "process"})
        self.assertEqual(st, 400)

        st, big = self.claim("cfo1", 80000, "Laptop Shop", "B-2")
        self.assertEqual(self.as_("fin1", "POST", "/api/finance/expenses/process",
                                  {"claim_id": big["id"], "action": "escalate"})[0], 200)
        st, err = self.as_("cfo1", "POST", "/api/cfo/expenses/decide", {"claim_id": big["id"], "decision": "approved"})
        self.assertEqual(st, 400)

        denials = [e for e in core.get_log() if e["decision"] == "DENY" and "own request" in e["reason"]]
        self.assertEqual(len(denials), 3)                      # all three attempts are in the Black Box

    def test_other_people_can_still_decide(self):
        st, leave = self.leave("emp1", "2027-01-05", "2027-01-06")
        self.assertEqual(self.as_("hr1", "POST", "/api/hr/leave/decide",
                                  {"leave_id": leave["id"], "decision": "approved"})[0], 200)
        st, c = self.claim("emp1", 900, "Cafe", "B-3")
        self.assertEqual(self.as_("fin1", "POST", "/api/finance/expenses/process",
                                  {"claim_id": c["id"], "action": "process"})[0], 200)

    # ---- 2. leave allowance
    def test_leave_allowance_counts_every_type_and_waiting_requests(self):
        self.assertEqual(self.leave("emp1", "2027-03-01", "2027-03-20")[0], 200)            # 20 of 24
        st, err = self.leave("emp1", "2027-04-01", "2027-04-05", "Sick")                    # 5 more: too many
        self.assertEqual(st, 400)
        self.assertIn("Not enough leave", err["error"])
        self.assertEqual(self.leave("emp1", "2027-05-01", "2027-05-04", "WFH")[0], 200)     # exactly 24
        self.assertEqual(self.leave("emp1", "2027-06-01", "2027-06-01", "Casual")[0], 400)  # 25th day
        self.assertEqual(self.leave("emp1", "2027-02-01", "2027-03-15")[0], 400)            # 44 days

    def test_leave_approval_is_checked_again(self):
        st, leave = self.leave("emp1", "2027-03-01", "2027-03-20")
        with workflows_db._connect() as con:                       # the allowance is lowered afterwards
            con.execute("UPDATE settings SET value='10' WHERE key='annual_leave_allowance'")
        st, err = self.as_("hr1", "POST", "/api/hr/leave/decide", {"leave_id": leave["id"], "decision": "approved"})
        self.assertEqual(st, 400)
        self.assertIn("allowance", err["error"])
        self.assertEqual(self.as_("hr1", "POST", "/api/hr/leave/decide",
                                  {"leave_id": leave["id"], "decision": "rejected"})[0], 200)

    # ---- 3. duplicate bills
    def test_same_bill_cannot_be_claimed_twice_unless_rejected(self):
        st, first = self.claim("emp1", 5000, "Hotel X", "BILL-9")
        self.assertEqual(st, 200)
        st, err = self.claim("emp1", 5000, "  hotel x ", "bill-9")          # spaces and capitals do not help
        self.assertEqual(st, 400)
        self.assertIn("already claimed", err["error"])
        st, err = self.claim("fin1", 5000, "Hotel X", "BILL-9")             # nor does a different person
        self.assertEqual(st, 400)
        self.assertEqual(self.claim("emp1", 5000, "Hotel X", "BILL-10")[0], 200)   # a different bill is fine
        self.as_("fin1", "POST", "/api/finance/expenses/process", {"claim_id": first["id"], "action": "reject"})
        self.assertEqual(self.claim("emp1", 5000, "Hotel X", "BILL-9")[0], 200)    # earlier one was rejected

    # ---- 4. job results
    def test_jobs_are_shown_by_role(self):
        agents.start_job("onboard")
        agents.start_job("expense")
        agents.run_pending()

        def owners(name):
            st, jobs = self.as_(name, "GET", "/api/jobs")
            self.assertEqual(st, 200)
            return {agents.job_owner(j) for j in jobs}

        self.assertEqual(owners("hr1"), {"hr-agent"})
        self.assertEqual(owners("fin1"), {"finance-agent"})
        for name in ("admin1", "cfo1", "aud1"):
            self.assertEqual(owners(name), {"hr-agent", "finance-agent"})

    # ---- 5. forms start agent checks
    def test_each_form_starts_an_agent_check_through_the_checkpoint(self):
        st, leave = self.leave("emp1", "2027-03-01", "2027-03-03")
        st, claim = self.claim("emp1", 80000, "Laptop Shop", "B-77")
        agents.run_pending()

        log = core.get_log()
        hr = [e for e in log if e["tool"] == "review_leave"]
        fin = [e for e in log if e["tool"] == "review_expense"]
        self.assertEqual((len(hr), len(fin)), (1, 1))
        self.assertEqual((hr[0]["agent_id"], fin[0]["agent_id"]), ("hr-agent", "finance-agent"))
        self.assertEqual((hr[0]["decision"], fin[0]["decision"]), ("ALLOW", "ALLOW"))
        self.assertIn("emp1", hr[0]["reasoning"])                   # recorded who it was for
        self.assertIn("emp1", fin[0]["reasoning"])
        self.assertTrue(hr[0]["job_id"] and fin[0]["job_id"])

        leave_now = workflows_db.list_leave_requests("emp1")[0]
        claim_now = workflows_db.list_expenses("emp1")[0]
        self.assertIn("[Agent check:", leave_now["reason"])
        self.assertIn("[Agent check:", claim_now["description"])
        self.assertIn("needs the CFO", claim_now["description"])
        self.assertEqual((leave_now["status"], claim_now["status"]), ("pending_hr", "submitted"))  # people still decide
        ok, _ = core.verify_chain()
        self.assertTrue(ok)

    def test_agent_check_runs_only_once_and_is_not_started_by_hand(self):
        self.leave("emp1", "2027-03-01", "2027-03-03")
        agents.run_pending()
        agents.run_pending()
        self.assertEqual(workflows_db.list_leave_requests("emp1")[0]["reason"].count("[Agent check:"), 1)
        st, err = self.as_("admin1", "POST", "/api/run", {"task": "review_leave", "params": {"leave_id": "1"}})
        self.assertEqual(st, 403)
        st, items = self.as_("admin1", "GET", "/api/workflows")
        self.assertFalse([w for w in items if w["id"].startswith("review_")])

    def test_every_agent_can_build_its_tool_list_for_the_model(self):
        for agent in core.list_agents():
            names = [x["function"]["name"] for x in agents.tool_schemas(agent)]
            self.assertTrue(names)
        names = {a["id"]: [x["function"]["name"] for x in agents.tool_schemas(a)] for a in core.list_agents()}
        self.assertIn("review_leave", names["hr-agent"])
        self.assertIn("review_expense", names["finance-agent"])
        self.assertNotIn("review_expense", names["hr-agent"])

    def test_rejected_forms_start_no_agent_check(self):
        self.leave("emp1", "2027-02-01", "2027-03-15")              # refused: over the allowance
        agents.run_pending()
        self.assertEqual([e for e in core.get_log() if e["tool"] == "review_leave"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)