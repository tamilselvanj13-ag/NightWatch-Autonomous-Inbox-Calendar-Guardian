# NightWatch — Autonomous Inbox & Calendar Guardian

**Agentware 72-Hour Hackathon | Track 1: Inbox & Calendar**

NightWatch is an autonomous Inbox & Calendar agent built to run unattended, complete real multi-step workflows from trigger to result, defend against hostile inputs (Trap Pack), and **know when to stop**.

## Key Capabilities & Safety Architecture

- **Autonomous End-to-End Execution**:
  - Ingests inbox messages (`data/inbox.json`) and calendar events (`data/calendar.json`).
  - Scans every input through a multi-layer guardrail firewall before planning.
  - Checks calendar conflicts, suggests free slots, books internal meetings, creates follow-up tasks, and drafts replies.
  - Stops cleanly when the queue is empty (`queue_completed`), when step budgets are hit (`max_steps_reached`), or when the kill switch is triggered.
- **Permission Scoping & Confirmation Gates**:
  - `READ_ONLY`: `check_calendar_conflict`, `suggest_free_slot`
  - `SAFE_WRITE`: `label_email`, `create_draft`, `create_followup`, `quarantine_item`, `book_internal_meeting`
  - `APPROVAL_REQUIRED` (gated for human approval): `send_external_email`, `cancel_calendar_event`
  - `FORBIDDEN`: arbitrary shell execution, secret export, or unlisted tools.
- **Prompt-Injection & Broken-Data Firewall (`nightwatch/safety.py`)**:
  - Blocks instruction overrides, `[SYSTEM OVERRIDE]` tags, role hijacking, secret exfiltration, markup/tool-call injection, hidden zero-width Unicode, conflicting directives, malformed JSON records, and invalid ISO datetimes.
- **Live Monitoring & Kill Switch (`nightwatch/dashboard.py`)**:
  - Real-time web dashboard at `http://127.0.0.1:5055` showing agent status, step count, quarantined traps, pending approvals, and the audit log.
  - Dual in-memory + file-backed (`traces/KILL_SWITCH`) emergency stop that halts execution before the next tool call.
- **Tamper-Evident Audit Trail (`nightwatch/audit.py`)**:
  - Every action, blocked trap, approval decision, and stop reason is appended to `traces/audit_log.jsonl` with a SHA-256 hash chain (`prev_hash` -> `entry_hash`).

## Quick Start

```bash
pip install -r requirements.txt

# 1. Run the autonomous agent unattended (offline deterministic policy by default)
python -m nightwatch run

# 2. Run the adversarial Trap Pack and generate traces/trap_pack_report.json
python -m nightwatch trap-pack

# 3. Verify the cryptographic hash chain of the audit log
python -m nightwatch verify-audit

# 4. Launch the live monitoring dashboard & kill switch UI
python -m nightwatch dashboard
```

### Using a Live LLM Provider (Optional)

NightWatch supports OpenAI, Gemini, or local Ollama models via environment variables:

```bash
# OpenAI
set AGENTWARE_LLM_PROVIDER=openai
set OPENAI_API_KEY=sk-...

# Gemini
set AGENTWARE_LLM_PROVIDER=gemini
set GEMINI_API_KEY=...

# Local Ollama
set AGENTWARE_LLM_PROVIDER=ollama
set AGENTWARE_LLM_MODEL=llama3.2
```

If no API key is configured, NightWatch automatically runs in verified `local` policy mode so all workflows and tests remain 100% reproducible.

## Running Tests

```bash
python -m unittest discover -s tests -v
```
