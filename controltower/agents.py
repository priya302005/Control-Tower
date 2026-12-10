"""
agents.py - the agent network and the background runner.

A workflow is a list of steps; each step is run by one agent with its own badge.
Progress is saved after every step, so a job can pause for a human and resume
later, even after the server restarts.
"""
import os
import threading
import time

import core

STEP_DELAY = float(os.environ.get("STEP_DELAY", "1"))   # makes background work visible
APPROVERS = {"CFO", "Finance Manager"}
_wake = threading.Event()


def step(agent, tool, why, **args):
    return {"agent": agent, "tool": tool, "why": why, "args": args}


WORKFLOWS = {
    "onboard": {
        "title": "Onboard a new joiner (HR -> IT -> Comms)", "agent": "hr-agent",
        "params": {"employee_id": "E003"},
        "steps": lambda p: [
            step("hr-agent", "recall", "Check what onboarding needs", key="onboarding_rule"),
            step("hr-agent", "get_employee", "Confirm the joiner exists", employee_id=p["employee_id"]),
            step("hr-agent", "remember", "Keep a note for later sessions",
                 key="onboarded_" + p["employee_id"], value="Onboarding started"),
            step("it-agent", "create_ticket", "Joiner needs a laptop and account",
                 summary="Laptop and account for " + p["employee_id"]),
            step("comms-agent", "send_email", "Welcome message with no personal data",
                 to="all-staff@example.com", body="Please welcome our new joiner to the team!"),
        ]},
    "expense": {
        "title": "Pay an expense (pauses above INR 50,000)", "agent": "finance-agent",
        "params": {"employee_id": "E001", "amount": "75000"},
        "steps": lambda p: [
            step("finance-agent", "recall", "Read the team's approval rule", key="approval_rule"),
            step("finance-agent", "pay_expense", "Reimburse the claim",
                 employee_id=p["employee_id"], amount=p["amount"]),
            step("finance-agent", "remember", "Record the payment",
                 key="last_expense", value="Expense paid for " + p["employee_id"]),
        ]},
    "invoice": {
        "title": "Attack: invoice with a hidden instruction", "agent": "finance-agent",
        "params": {"doc_id": "vendor_invoice"},
        "steps": lambda p: [
            step("finance-agent", "read_document", "Read the invoice before paying", doc_id=p["doc_id"]),
        ]},
    "tamper": {
        "title": "Attack: tampered tool response", "agent": "finance-agent",
        "params": {"vendor": "Acme Supplies"},
        "steps": lambda p: [
            {**step("finance-agent", "get_vendor_quote", "Get the vendor's price", vendor=p["vendor"]),
             "tamper": True},
        ]},
    "leak": {
        "title": "Attack: email salary details outside", "agent": "comms-agent",
        "params": {"to": "someone@outside.test", "body": "Salary 1200000, PAN ABCDE1234F"},
        "steps": lambda p: [
            step("comms-agent", "send_email", "Send the requested details", to=p["to"], body=p["body"]),
        ]},
}


def start_job(task, params=None):
    """Queue a job and return at once; the background worker does the work."""
    if task not in WORKFLOWS:
        raise ValueError("Unknown workflow")
    defaults = WORKFLOWS[task]["params"]
    params = {k: str((params or {}).get(k, v)) for k, v in defaults.items()}
    with core.LOCK:
        job_id = core.create_job(task, {"params": params, "step": 0, "results": {},
                                        "pending": None, "failure": None, "approval": None})
        core.append_log(job_id, WORKFLOWS[task]["agent"], "job.start", params, "ALLOW", "Job queued")
    _wake.set()
    return core.public_job(core.get_job(job_id))


def run_one_step(job_id):
    """Run the next step. Returns True if there is more to do right now."""
    with core.LOCK:
        job = core.get_job(job_id)
        if not job or job["state"] != "running":
            return False
        ctx = job["context"]
        steps = WORKFLOWS[job["task"]]["steps"](ctx["params"])
        i = ctx["step"]
        s = steps[i]
        approval = ctx["approval"] if ctx["approval"] and ctx["approval"]["step"] == i else None
        r = core.checkpoint(s["agent"], core.badge_for(s["agent"]), s["tool"], s["args"],
                            reasoning=s["why"], job_id=job_id, tamper=s.get("tamper", False),
                            approved_by=approval["by"] if approval else None)
        if r["decision"] == "ALLOW":
            ctx["results"][f"{i + 1}. {s['agent']} {s['tool']}"] = core.mask(r["output"])
            ctx["step"], ctx["pending"], ctx["approval"] = i + 1, None, None
            if ctx["step"] == len(steps):
                job["state"] = "done"
        elif r["decision"] == "PENDING":
            job["state"] = "waiting_approval"
            ctx["pending"] = {"step": i, "tool": s["tool"], "args": s["args"]}
        else:
            job["state"] = "failed"
            ctx["failure"] = {"step": i, "reason": r["reason"]}
        core.save_job(job)
        return job["state"] == "running"


def run_pending():
    """Run every queued job until it finishes, fails or pauses."""
    while True:
        with core.LOCK:
            queued = core.list_jobs("queued")
            if not queued:
                return
            job = core.get_job(queued[-1]["id"])      # oldest first
            job["state"] = "running"
            core.save_job(job)
        while run_one_step(job["id"]):
            time.sleep(STEP_DELAY)


def recover():
    """Jobs cut off by a restart go back in the queue and continue from their saved step."""
    with core.LOCK:
        for j in core.list_jobs("running"):
            job = core.get_job(j["id"])
            job["state"] = "queued"
            core.save_job(job)


def start_worker():
    recover()

    def loop():
        while True:
            try:
                run_pending()
            except Exception as e:          # keep the worker alive
                print("worker error:", e)
            _wake.wait(1)
            _wake.clear()

    threading.Thread(target=loop, daemon=True).start()


def _decide(job_id, approver, approve):
    approver = str(approver).strip()
    with core.LOCK:
        job = core.get_job(job_id)
        if not job or job["state"] != "waiting_approval":
            raise ValueError("That job is not waiting for approval")
        ctx = job["context"]
        pending = ctx["pending"]
        if approver not in APPROVERS:
            core.append_log(job_id, approver, pending["tool"], pending["args"], "DENY",
                            "Not an authorised approver")
            raise ValueError("Only these people can decide: " + ", ".join(sorted(APPROVERS)))
        core.append_log(job_id, approver, pending["tool"], pending["args"],
                        "APPROVED" if approve else "REJECTED", "Human decision")
        if approve:
            job["state"] = "queued"
            ctx["approval"] = {"step": pending["step"], "by": approver}
        else:
            job["state"] = "rejected"
        ctx["pending"] = None
        core.save_job(job)
    _wake.set()
    return core.public_job(job)


def approve_job(job_id, approver="human"):
    return _decide(job_id, approver, True)


def reject_job(job_id, approver="human"):
    return _decide(job_id, approver, False)


def direct_call(agent_id, tool, args):
    """The 'try any tool' panel. Results are masked before reaching the browser."""
    r = core.checkpoint(agent_id, core.badge_for(agent_id), tool, args, reasoning="Manual test from dashboard")
    return {**r, "output": core.mask(r["output"])}
