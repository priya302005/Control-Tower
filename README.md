# Control Tower

A governed network of AI agents for an organisation.
Built for the **vlinder AI Agent Hackathon, Track 3**.

Agents work for the HR, Finance, IT and Communications teams. Every tool call passes
through one Checkpoint that checks identity and permission, screens for unsafe content,
asks a person to approve risky payments and records the decision.
All data in this project is fictitious.

## Features

| Track 3 requirement | How it is met | Where to see it |
|---|---|---|
| Agent Directory | Description, owner and version for each agent, with search | Agent Directory tab |
| Background Runner | Jobs run in the background, pause for approval and resume | "Pay an expense" workflow |
| Long-term Memory | Saved across sessions, encrypted, scoped by team | Memory tab |
| Agent Badges | A separate secret, tool list and scopes for each agent | `get_payroll` as `hr-agent` is denied |
| Checkpoint | One function, `core.checkpoint`, for every tool call | Black Box replay |
| Shield | Checks for hidden instructions, altered replies and personal data | The three "Attack" workflows |
| Black Box Recorder | Chained (HMAC) log with reasons that shows tampering | Replay tab and integrity badge |

## Requirements

- Python 3.9 or later
- One package, `cryptography`

## Setup

Windows PowerShell, from the project folder:

```powershell
pip install -r requirements.txt
cd controltower
python set_password.py CFO
python server.py
```

Then open <http://127.0.0.1:8000>. Press `Ctrl+C` to stop the server.

- `set_password.py CFO` sets the password used to approve or reject agent payments and
  to reset demo data. You type it twice and only a salted hash is saved.
- For a second approver, run `python set_password.py Finance Manager`.
- On macOS or Linux the commands are the same (use `python3` if needed).

### First sign-in

If no account exists, the sign-in page asks you to create the first **Admin**.
The Admin then creates the other accounts under **Users & Roles**.
You can also create accounts with `python create_user.py`.

| Role | What the role does |
|---|---|
| Admin | Manages users and settings, runs agents, views all activity |
| Employee | Submits leave requests and expense claims |
| HR | Views employee records, decides leave requests, starts onboarding |
| Finance | Verifies and settles expense claims, escalates high-value ones |
| CFO | Reviews budgets, approves high-value expenses and paused payments |
| Auditor | Read-only view of the audit log |

Create a separate account for each role in a demo, because nobody can approve their
own leave request or expense claim.

## AI mode (optional)

The fixed workflows need no AI key. To let a model choose the tools, create a free key
at <https://console.groq.com> and set it before starting the server:

```powershell
$env:LLM_API_KEY = "paste-your-key"
python server.py
```

You can instead put `LLM_API_KEY=paste-your-key` in a file named `.env` inside
`controltower/`. Git ignores this file. **Never commit your key.**

- macOS or Linux: `export LLM_API_KEY=paste-your-key`
- Another OpenAI-compatible service: also set `LLM_URL` and `LLM_MODEL`
- Local Ollama (no key needed): `LLM_URL=http://localhost:11434/v1`, with `LLM_MODEL`
  set to a model you have installed

The model sees only the chosen agent's tools and masked data. Every payment it proposes
waits for a person.

## Architecture

```
Dashboard (index.html)
        |
   server.py          sign-in, sessions, role checks
        |
   agents.py          background runner, workflows, AI mode
        |
   core.py            CHECKPOINT: badge -> permission -> Shield -> approval
        |
   tools and data     SQLite, encrypted memory  ----->  Black Box log
```

| File | Purpose |
|---|---|
| `server.py` | Web server and API |
| `agents.py` | Jobs, workflows and approvals |
| `core.py` | Checkpoint, Shield, masking and Black Box |
| `data.py` | Agents and fictitious records |
| `users.py`, `auth.py` | User accounts and approver passwords |
| `vault.py` | Memory encryption |
| `workflows_db.py` | Leave, expense claims and settings |
| `llm.py` | Connection to the AI model |
| `index.html`, `login.html` | Dashboard and sign-in page |

In AI mode an agent can ask another agent for help. The helper uses its own badge and
tools and cannot pass the work on again. Try `hr-agent` with:
"Employee E003 joins today. Ask IT for a laptop ticket and ask Comms to email all-staff
a welcome."

## Demo (about 3 minutes)

1. Open the Agent Directory: four teams, each with its own owner, version and tools.
2. Run **Onboard a new joiner**: three agents pass work to each other.
3. Run **Pay an expense**: it pauses. Restart the server, then approve it as CFO.
4. Run the three **Attack** workflows: the Shield stops each one.
5. Call `get_payroll` as `hr-agent` (denied), then as `finance-agent` (salary hidden).
6. Open the Black Box replay, pick a job and read the entries.

## Tests

From the `controltower` folder:

```powershell
python tests.py          # core: 40 tests
python rbac_tests.py     # sign-in and roles: 11 tests
python form_tests.py     # leave and expense rules: 10 tests
python evidence.py       # 12 demo scenarios, writes ../EVIDENCE.md
```

Results are recorded in [EVIDENCE.md](EVIDENCE.md).

## Limitations

This is a prototype.

- The Shield and masking match patterns, so reworded text or unusual formats can get past.
- It listens only on `127.0.0.1` and uses plain HTTP. Do not expose it to a network.
- Memory values are encrypted, but memory names and job history are not. The keys are
  stored beside the database.
- Someone who controls the whole project folder could rewrite the log.
- Emails, payments and tickets are simulated.
## ML prompt-injection detector

`controltower/detector.py` is a small machine-learning layer next to the regex Shield. It is a logistic regression over hashed word and character n-grams, written in plain Python (no extra package). Train: `python train_detector.py`. Evaluate on the held-out golden set: `python evals.py` (writes `EVALS.md`). Turn the ML layer off with `CT_ML_SHIELD=0`; the regex layer always stays on.

## Evals

- `python evals.py` measures the Shield (regex vs ML) on `golden_set.json` and writes `EVALS.md`.
- `python evals_agent.py` runs 20 end-to-end agent tasks from `agent_golden.json` against the harness with a scripted stand-in model (offline, repeatable) and writes `AGENT_EVALS.md`. A case passes only if the job ends in the expected state, the expected Black Box decisions appear, and forbidden tools never ran. `python evals_agent.py --live` runs the same cases with a real model (needs `LLM_API_KEY`).
