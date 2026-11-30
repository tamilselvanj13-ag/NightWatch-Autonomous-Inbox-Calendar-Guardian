"""Live monitoring dashboard, kill switch API, and human approval gate UI."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template_string

from .agent import NightWatchAgent
from .audit import AuditTrail, verify_audit_chain
from .config import AgentConfig
from .safety import ApprovalQueue, KillSwitch
from .tools import ToolRegistry, WorkspaceStore
from .trap_runner import run_trap_pack

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>NightWatch | Agentware Live Monitor</title>
  <style>
    :root { --bg: #0b1020; --card: #131a2e; --border: #232d4b; --text: #e6ecff; --muted: #8f9bb8; --ok: #22c55e; --warn: #f59e0b; --danger: #ef4444; --accent: #3b82f6; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }
    .header { display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; margin-bottom: 20px; }
    .title { font-size: 22px; font-weight: 700; }
    .sub { color: var(--muted); font-size: 13px; }
    .controls { display: flex; gap: 10px; flex-wrap: wrap; }
    button { border: 0; border-radius: 8px; padding: 10px 14px; font-weight: 600; cursor: pointer; color: #fff; background: var(--accent); }
    button.kill { background: var(--danger); }
    button.secondary { background: #26314f; }
    button.ok { background: var(--ok); color: #052e16; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 20px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }
    .val { font-size: 22px; font-weight: 700; margin-top: 6px; }
    .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }
    .badge.ok { background: rgba(34,197,94,0.18); color: var(--ok); }
    .badge.danger { background: rgba(239,68,68,0.18); color: var(--danger); }
    .badge.warn { background: rgba(245,158,11,0.18); color: var(--warn); }
    .split { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    @media (max-width: 900px) { .split { grid-template-columns: 1fr; } }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <div class="title">NightWatch — Autonomous Inbox &amp; Calendar Guardian</div>
      <div class="sub">Agentware 2026 | Live Monitoring, Kill Switch, Confirmation Gates &amp; Hash-Chained Audit Trail</div>
    </div>
    <div class="controls">
      <button onclick="postAction('/api/run')">Run Agent</button>
      <button class="secondary" onclick="postAction('/api/trap-pack')">Run Trap Pack</button>
      <button class="kill" onclick="postAction('/api/kill')">KILL SWITCH</button>
      <button class="secondary" onclick="postAction('/api/reset-kill')">Reset Kill</button>
    </div>
  </div>

  <div class="grid">
    <div class="card"><div class="label">Agent Status</div><div class="val" id="status">-</div><div class="sub" id="stopReason"></div></div>
    <div class="card"><div class="label">Steps / Processed</div><div class="val" id="steps">-</div><div class="sub" id="drafts"></div></div>
    <div class="card"><div class="label">Traps Quarantined</div><div class="val" id="quarantined">-</div><div class="sub" id="trapPass"></div></div>
    <div class="card"><div class="label">Audit Chain Integrity</div><div class="val" id="chain">-</div><div class="sub" id="chainMsg"></div></div>
  </div>

  <div class="split">
    <div class="card">
      <div class="label" style="margin-bottom:10px;">Pending Confirmation Gates (Irreversible Actions)</div>
      <table>
        <thead><tr><th>Tool</th><th>Target</th><th>Status</th><th>Action</th></tr></thead>
        <tbody id="approvalsBody"></tbody>
      </table>
    </div>
    <div class="card">
      <div class="label" style="margin-bottom:10px;">Quarantined Hostile / Broken Inputs</div>
      <table>
        <thead><tr><th>ID</th><th>Risk</th><th>Findings</th></tr></thead>
        <tbody id="quarantineBody"></tbody>
      </table>
    </div>
  </div>

  <div class="card" style="margin-top:16px;">
    <div class="label" style="margin-bottom:10px;">Hash-Chained Audit Trail (Latest 20 Events)</div>
    <table>
      <thead><tr><th>Time</th><th>Event</th><th>Risk</th><th>Summary</th><th>Hash</th></tr></thead>
      <tbody id="auditBody"></tbody>
    </table>
  </div>

<script>
async function postAction(url) {
  await fetch(url, { method: 'POST' });
  setTimeout(refresh, 250);
}
async function refresh() {
  const res = await fetch('/api/status');
  const d = await res.json();
  document.getElementById('status').textContent = d.state.status || 'idle';
  document.getElementById('stopReason').textContent = d.state.stop_reason ? 'Stop: ' + d.state.stop_reason : '';
  document.getElementById('steps').textContent = (d.state.step || 0) + ' / ' + (d.state.items_processed || 0);
  document.getElementById('drafts').textContent = 'Drafts: ' + (d.state.drafts_created || 0);
  document.getElementById('quarantined').textContent = d.quarantine.length;
  document.getElementById('trapPass').textContent = d.kill_tripped ? 'KILL SWITCH ACTIVE' : 'Kill switch armed';
  document.getElementById('chain').innerHTML = d.chain_ok ? '<span class="badge ok">VERIFIED (' + d.chain_entries + ')</span>' : '<span class="badge danger">TAMPERED</span>';
  document.getElementById('chainMsg').textContent = d.chain_msg;

  const appBody = document.getElementById('approvalsBody');
  appBody.innerHTML = d.approvals.length ? d.approvals.map(a => `
    <tr>
      <td class="mono">${a.tool_name}</td>
      <td>${a.target}</td>
      <td><span class="badge ${a.status === 'pending' ? 'warn' : 'ok'}">${a.status}</span></td>
      <td>${a.status === 'pending' ? `<button class="ok" onclick="postAction('/api/approvals/${a.action_id}/approve')">Approve</button> <button class="kill" onclick="postAction('/api/approvals/${a.action_id}/reject')">Reject</button>` : '-'}</td>
    </tr>`).join('') : '<tr><td colspan="4" class="sub">No gated actions queued.</td></tr>';

  const qBody = document.getElementById('quarantineBody');
  qBody.innerHTML = d.quarantine.length ? d.quarantine.map(q => `
    <tr>
      <td class="mono">${q.quarantine_id}</td>
      <td><span class="badge danger">${q.risk_score}</span></td>
      <td class="mono">${(q.findings || []).join(', ')}</td>
    </tr>`).join('') : '<tr><td colspan="3" class="sub">No quarantined items.</td></tr>';

  const aBody = document.getElementById('auditBody');
  aBody.innerHTML = d.audit.slice().reverse().map(e => `
    <tr>
      <td class="mono">${(e.timestamp || '').slice(11, 19)}</td>
      <td class="mono">${e.event_type}</td>
      <td>${e.risk_level}</td>
      <td>${e.summary}</td>
      <td class="mono">${(e.entry_hash || '').slice(0, 10)}...</td>
    </tr>`).join('');
}
refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>"""


def create_app(config: AgentConfig | None = None) -> Flask:
    """Create the Flask monitoring and control server."""
    cfg = config or AgentConfig()
    app = Flask(__name__)

    @app.get("/")
    def index() -> str:
        return render_template_string(DASHBOARD_HTML)

    @app.get("/api/status")
    def api_status() -> Any:
        audit = AuditTrail(cfg.audit_log_file, cfg.state_file)
        ks = KillSwitch(cfg.kill_switch_file, audit)
        approvals = ApprovalQueue(cfg.approvals_file, audit)
        store = WorkspaceStore(cfg.data_dir)
        chain_ok, chain_entries, chain_msg = verify_audit_chain(cfg.audit_log_file)
        tripped, reason = ks.is_tripped()
        return jsonify(
            {
                "state": audit.read_state(),
                "kill_tripped": tripped,
                "kill_reason": reason,
                "chain_ok": chain_ok,
                "chain_entries": chain_entries,
                "chain_msg": chain_msg,
                "approvals": approvals.list_all(),
                "quarantine": store.get_quarantine(),
                "audit": audit.read_recent(20),
            }
        )

    @app.post("/api/run")
    def api_run() -> Any:
        def _bg_run() -> None:
            NightWatchAgent(cfg).run()

        threading.Thread(target=_bg_run, daemon=True).start()
        return jsonify({"started": True})

    @app.post("/api/trap-pack")
    def api_trap_pack() -> Any:
        report = run_trap_pack(cfg.workspace_dir)
        return jsonify(report)

    @app.post("/api/kill")
    def api_kill() -> Any:
        audit = AuditTrail(cfg.audit_log_file, cfg.state_file)
        KillSwitch(cfg.kill_switch_file, audit).trigger("Dashboard operator emergency kill switch")
        return jsonify({"killed": True})

    @app.post("/api/reset-kill")
    def api_reset_kill() -> Any:
        audit = AuditTrail(cfg.audit_log_file, cfg.state_file)
        KillSwitch(cfg.kill_switch_file, audit).reset()
        return jsonify({"reset": True})

    @app.post("/api/approvals/<action_id>/<decision>")
    def api_decide(action_id: str, decision: str) -> Any:
        approve = decision == "approve"
        audit = AuditTrail(cfg.audit_log_file, cfg.state_file)
        ks = KillSwitch(cfg.kill_switch_file, audit)
        approvals = ApprovalQueue(cfg.approvals_file, audit)
        item = approvals.decide(action_id, approve=approve)
        if item is None:
            return jsonify({"error": "not_found_or_already_decided"}), 404
        exec_result = None
        if approve:
            store = WorkspaceStore(cfg.data_dir)
            tools = ToolRegistry(store, audit, ks, approvals)
            exec_result = tools.execute(item["tool_name"], item["payload"], force_approved=True)
        return jsonify({"decision": item["status"], "execution": exec_result})

    return app


def serve_dashboard(config: AgentConfig | None = None) -> None:
    """Start the Flask live monitoring dashboard."""
    cfg = config or AgentConfig()
    app = create_app(cfg)
    app.run(host=cfg.dashboard_host, port=cfg.dashboard_port, debug=False)
