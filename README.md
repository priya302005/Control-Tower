# Control Tower

A governed network of agents. vlinder AI Agent Hackathon, Track 3.

## Run

Python 3.9+ and one package.

    pip install -r requirements.txt
    cd controltower
    python server.py        # open http://127.0.0.1:8000
    python tests.py
    python rbac_tests.py

## First-Time Login & 6-Role RBAC Setup

Every user must sign in at `http://127.0.0.1:8000/login`.

- **First run in browser**: If no accounts exist yet, `/login` opens the **Create Initial Admin Account** screen so you can create the first `Admin` user right away.
- **CLI alternative**: From `controltower/`, run `python create_user.py` to create accounts locally.
- **Role Management**: Once signed in as `Admin`, open **Users & Roles** to create staff accounts and assign any of the six roles:
  - **Admin**: Create users, assign roles, configure system settings, run AI/workflows, view all activity
  - **Employee**: Submit leave requests and expense claims, track own requests and balances
  - **HR**: View employee records, approve or reject leave requests, trigger HR onboarding
  - **Finance**: Verify bills and receipts, settle expenses within limit, escalate high-value claims to CFO
  - **CFO**: Review department budget reports, approve high-value expenses and paused agent payments
  - **Auditor**: Read-only compliance center (Black Box replay, approval trails, suspicious/403 alert detection)

Unauthorized API calls return `403 Forbidden` and are automatically recorded in the Black Box ledger.

## Set the approver password (do this first)

    cd controltower
    python set_password.py CFO

You type it twice and it stays hidden. Only a salted hash is saved, in
`approvers.json`, which Git ignores. It is needed to approve or reject a payment
and to reset the demo data. Five wrong tries lock that approver for a minute.
For the second approver: `python set_password.py Finance Manager`.

## Turn on the AI agent

Create a free API key at https://console.groq.com, then set it in the same
terminal before starting the server (Windows PowerShell):

    $env:LLM_API_KEY = "paste-your-key"
    python server.py

On macOS or Linux use `export LLM_API_KEY=paste-your-key`. Never commit the key.
To use another OpenAI-compatible service, also set `LLM_URL` and `LLM_MODEL`.
A local Ollama model needs no key: `LLM_URL=http://localhost:11434/v1`.

## How it fits together

    Dashboard (index.html) -> server.py -> agents.py (background runner)
                                               |
                                               v
                            core.py CHECKPOINT: badge -> permission -> Shield -> approval
                                               |
                                      tools / data / memory -> Black Box

There are two ways to run an agent. "Ask an AI agent" lets a model choose the
tools. The fixed workflows need no model and are repeatable. Both go through the
same Checkpoint. The model gets only that agent's tools and only masked data, and
every payment it proposes waits for a person. All data is fictitious.

## Agent handoffs

In AI mode an agent can ask another one for help (`can_ask` in `data.py`). The
request passes through the Checkpoint, the helper uses its own badge and tools,
and a helper cannot pass the work on again. Try `hr-agent` with:
"Employee E003 joins today. Ask IT for a laptop ticket and ask Comms to email
all-staff a welcome."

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

- Approvals and reset need a password. Viewing the dashboard and running tasks do not.
- The password crosses plain HTTP, which is acceptable only on 127.0.0.1.
- Nobody can decide their own leave or expense claim, so a demo needs a separate
  account for each role. Account passwords need at least 8 characters.
- One background worker runs jobs in turn, so a slow AI reply delays the next job.
- If the server stops in the middle of a step, that step can run again on restart.
- The server listens on 127.0.0.1 only. Do not expose it to a network.
- The Shield uses pattern matching. A reworded attack can get past it; the
  permissions and approval step are the second line of defence.
- Memory values are encrypted with a key per team. Memory names, job history and
  the log are not encrypted; personal data in the log is masked.
- The memory keys sit in `controltower.db.memkeys` beside the database. This protects
  a copied database file, not a copied folder. The Memory tab shows values decrypted.
- Job history can hold a readable copy of a value an agent recalled.
- Someone who controls the whole folder, including the log key, could rewrite history.
- Badges live in one process; a real deployment would issue short-lived tokens.
- Emails, payments and tickets are simulated.
- The AI can choose the wrong tool or give a wrong answer. Only the permissions,
  Shield and approval step are enforced by code.
- Masking is pattern based, so names and unusual formats still reach the model.
