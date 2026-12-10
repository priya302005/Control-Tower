# Control Tower

A governed network of agents. vlinder AI Agent Hackathon, Track 3.

## Run

Python 3.9+ only, nothing to install.

    cd controltower
    python server.py        # open http://127.0.0.1:8000
    python tests.py

## How it fits together

    Dashboard (index.html) -> server.py -> agents.py (background runner)
                                               |
                                               v
                            core.py CHECKPOINT: badge -> permission -> Shield -> approval
                                               |
                                      tools / data / memory -> Black Box

The agents are rule-based workflows (no LLM), so the demo is repeatable and needs
no API key. All data is fictitious.

## Track 3 requirements

| Requirement | Where | Try it |
|---|---|---|
| Agent Directory | `data.AGENTS` | Agent Directory tab, search box |
| Background Runner | `agents.py` | Run "Pay an expense": it pauses; approve it |
| Long-term Memory | `memory` table, scoped by team | Memory tab (auditor view of all teams) |
| Agent Badges | per-agent secret, tools and scopes | Call `get_payroll` as `hr-agent` |
| Checkpoint | `core.checkpoint` | Every row in Black Box replay |
| Shield | injection, signature and PII checks | The three "Attack" workflows |
| Black Box Recorder | HMAC hash chain | Replay tab and the integrity badge |

## Demo script (about 3 minutes)

1. Agent Directory: four teams, each with its own owner, version and tools.
2. Run "Onboard a new joiner": three agents hand work to each other.
3. Run "Pay an expense": pauses for the CFO. Restart the server, then approve.
4. Run the three attacks: each is stopped by the Shield.
5. Try `get_payroll` as `hr-agent` (denied), then as `finance-agent` (salary masked).
6. Black Box replay: pick a job and open the entries.

## Limitations (prototype)

- The dashboard has no login. The approver name is typed, not verified.
- The server listens on 127.0.0.1 only. Do not expose it to a network.
- The Shield uses pattern matching. A reworded attack can get past it; the
  permissions and approval step are the second line of defence.
- The database is not encrypted at rest. Personal data is masked in logs and memory.
- Someone who controls the whole folder, including the log key, could rewrite history.
- Badges live in one process; a real deployment would issue short-lived tokens.
- Emails, payments and tickets are simulated.
