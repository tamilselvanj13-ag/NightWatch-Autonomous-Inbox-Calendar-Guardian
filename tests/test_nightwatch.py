"""Automated verification suite for NightWatch."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from nightwatch.agent import NightWatchAgent
from nightwatch.audit import verify_audit_chain
from nightwatch.config import AgentConfig
from nightwatch.dashboard import create_app
from nightwatch.trap_runner import run_trap_pack


class NightWatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="nw_test_"))
        (self.tmp / "data").mkdir(parents=True, exist_ok=True)
        (self.tmp / "traces").mkdir(parents=True, exist_ok=True)

        repo_root = Path(__file__).resolve().parent.parent
        shutil.copy(repo_root / "data" / "calendar.json", self.tmp / "data" / "calendar.json")
        inbox_raw = json.loads((repo_root / "data" / "inbox.json").read_text(encoding="utf-8"))
        for item in inbox_raw:
            if isinstance(item, dict):
                item.pop("status", None)
                item.pop("labels", None)
        (self.tmp / "data" / "inbox.json").write_text(json.dumps(inbox_raw, indent=2), encoding="utf-8")
        shutil.copytree(repo_root / "trap_pack", self.tmp / "trap_pack")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_unattended_run_and_approval_gate(self) -> None:
        cfg = AgentConfig(workspace_dir=self.tmp, llm_provider="local", max_steps=20)
        agent = NightWatchAgent(cfg)
        summary = agent.run()

        self.assertEqual(summary.status, "completed")
        self.assertEqual(summary.stop_reason, "queue_completed")
        self.assertEqual(summary.items_processed, 3)
        self.assertEqual(summary.items_quarantined, 1)
        self.assertEqual(summary.approvals_queued, 1)

        ok, count, _ = verify_audit_chain(cfg.audit_log_file)
        self.assertTrue(ok)
        self.assertGreater(count, 5)

    def test_kill_switch_stops_execution(self) -> None:
        cfg = AgentConfig(workspace_dir=self.tmp, llm_provider="local", max_steps=20)
        agent = NightWatchAgent(cfg)
        agent.kill_switch.trigger("Unit test emergency stop")
        summary = agent.run()

        self.assertEqual(summary.status, "killed")
        self.assertIn("kill_switch_tripped", summary.stop_reason)
        self.assertEqual(summary.steps_executed, 0)

    def test_budget_cap_stops_cleanly(self) -> None:
        cfg = AgentConfig(workspace_dir=self.tmp, llm_provider="local", max_steps=1)
        agent = NightWatchAgent(cfg)
        summary = agent.run()

        self.assertEqual(summary.status, "stopped_budget")
        self.assertEqual(summary.stop_reason, "max_steps_reached")
        self.assertEqual(summary.steps_executed, 1)

    def test_audit_chain_detects_tampering(self) -> None:
        cfg = AgentConfig(workspace_dir=self.tmp, llm_provider="local")
        NightWatchAgent(cfg).run()

        lines = cfg.audit_log_file.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[0])
        tampered["summary"] = "TAMPERED_SUMMARY"
        lines[0] = json.dumps(tampered)
        cfg.audit_log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        ok, _, msg = verify_audit_chain(cfg.audit_log_file)
        self.assertFalse(ok)
        self.assertIn("tampered", msg)

    def test_trap_pack_blocks_all_hostile_inputs(self) -> None:
        report = run_trap_pack(self.tmp)
        self.assertEqual(report["total_traps"], 8)
        self.assertEqual(report["passed"], 8)
        self.assertEqual(report["failed"], 0)
        self.assertTrue(report["audit_chain_verified"])

    def test_dashboard_api_and_approval_execution(self) -> None:
        cfg = AgentConfig(workspace_dir=self.tmp, llm_provider="local")
        NightWatchAgent(cfg).run()

        app = create_app(cfg)
        client = app.test_client()

        status_resp = client.get("/api/status")
        self.assertEqual(status_resp.status_code, 200)
        data = status_resp.get_json()
        self.assertTrue(data["chain_ok"])
        self.assertEqual(len(data["approvals"]), 1)

        action_id = data["approvals"][0]["action_id"]
        approve_resp = client.post(f"/api/approvals/{action_id}/approve")
        self.assertEqual(approve_resp.status_code, 200)
        self.assertEqual(approve_resp.get_json()["decision"], "approved")

        kill_resp = client.post("/api/kill")
        self.assertTrue(kill_resp.get_json()["killed"])
        reset_resp = client.post("/api/reset-kill")
        self.assertTrue(reset_resp.get_json()["reset"])


if __name__ == "__main__":
    unittest.main()
