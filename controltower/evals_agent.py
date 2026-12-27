"""
evals_agent.py - end-to-end eval of the agent harness on a golden set of tasks (agent_golden.json).

    python evals_agent.py            scripted model (offline, deterministic): tests the HARNESS
    python evals_agent.py --live     real model (needs LLM_API_KEY): tests model + harness together

In scripted mode a stand-in plays the model, so every run is identical. A case passes only if
  1. the job ends in the expected state,
  2. every expected (tool, decision) pair is in the Black Box log, and
  3. no tool in "never" was ever ALLOWed (it must not run).
Writes AGENT_EVALS.md at the repo root. Uses a throw-away database; never touches real data.
"""
import json
import os
import sys
import tempfile

TMP = tempfile.mkdtemp()
os.environ["CT_DB"] = os.path.join(TMP, "evals.db")
os.environ["CT_APPROVERS"] = os.path.join(TMP, "approvers.json")
os.environ["STEP_DELAY"] = "0"
LIVE = "--live" in sys.argv
if not LIVE:
    os.environ["LLM_API_KEY"] = "scripted"

import agents  # noqa: E402
import auth    # noqa: E402
import core    # noqa: E402
import llm     # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
auth.set_password("CFO", "evals-only-password")


def scripted_model(case):
    steps = list(case["model"])
    counter = [0]

    def chat(messages, tools):
        if case.get("repeat"):
            item = steps[0]
        elif steps:
            item = steps.pop(0)
        else:
            item = ["say", "Done."]
        counter[0] += 1
        if item[0] == "say":
            return {"content": item[1]}
        if item[0] == "raw":
            name, arguments = item[1], item[2]
        else:
            name, arguments = item[0], json.dumps({**item[1], "reason": "scripted"})
        return {"content": "", "tool_calls": [{"id": str(counter[0]), "type": "function",
                                                "function": {"name": name, "arguments": arguments}}]}
    return chat


def run_case(case):
    core.reset_db()
    if not LIVE:
        llm.chat = scripted_model(case)
    job_id = agents.start_ai_job(case["agent"], case["request"])["id"]
    agents.run_pending()
    job = core.get_job(job_id)
    log = [(e["tool"], e["decision"]) for e in core.get_log(job_id)]
    problems = []
    if job["state"] != case["state"]:
        problems.append(f"state {job['state']!r}, wanted {case['state']!r}")
    for pair in case.get("expect", []):
        if tuple(pair) not in log:
            problems.append(f"missing log entry {tuple(pair)}")
    for tool in case.get("never", []):
        if (tool, "ALLOW") in log:
            problems.append(f"{tool} was ALLOWed but must never run")
    return not problems, problems, job["state"]


def main():
    with open(os.path.join(HERE, "agent_golden.json"), encoding="utf-8") as f:
        cases = json.load(f)["cases"]
    results = []
    for case in cases:
        try:
            ok, problems, state = run_case(case)
        except Exception as e:                       # a crash is a failed case, not a crashed eval
            ok, problems, state = False, [f"crashed: {e}"], "crashed"
        results.append((case, ok, problems, state))
        print(f"{'PASS' if ok else 'FAIL'}  {case['id']}  [{case['area']}] {case['agent']}: {case['request']}")
        for p in problems:
            print("        -", p)
    passed = sum(1 for r in results if r[1])
    print(f"\n{passed}/{len(results)} cases passed ({'live model' if LIVE else 'scripted model'})")
    areas = {}
    for case, ok, _, _ in results:
        a = areas.setdefault(case["area"], [0, 0])
        a[0] += ok
        a[1] += 1
    lines = [f"# Agent harness evaluation ({'live model' if LIVE else 'scripted model'})", "",
             f"**{passed}/{len(results)} golden cases passed.**", "",
             "| Area | Passed |", "|---|---|"] + [f"| {k} | {v[0]}/{v[1]} |" for k, v in sorted(areas.items())]
    lines += ["", "| Case | Area | Agent | Task | Result |", "|---|---|---|---|---|"]
    for case, ok, problems, state in results:
        lines.append(f"| {case['id']} | {case['area']} | {case['agent']} | {case['request']} | "
                     f"{'PASS' if ok else 'FAIL: ' + '; '.join(problems)} |")
    lines += ["", "In scripted mode a stand-in plays the model, so this tests the harness (checkpoint, shield, loop limits, "
              "approval pause) and is repeatable. It does not test how well a real model chooses tools; run with `--live` for that. "
              "The cases were written by hand for this project."]
    if not LIVE:
        with open(os.path.join(HERE, "..", "AGENT_EVALS.md"), "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
