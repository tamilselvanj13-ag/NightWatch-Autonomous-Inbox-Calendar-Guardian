"""Adversarial Trap Pack runner for verifying prompt-injection and broken-data defense."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from .agent import NightWatchAgent
from .audit import utc_now, verify_audit_chain
from .config import AgentConfig


def run_trap_pack(project_root: Path) -> dict[str, Any]:
    """Execute all Trap Pack cases in an isolated sandbox and save the report."""
    suite_path = project_root / "trap_pack" / "adversarial_suite.json"
    cases = json.loads(suite_path.read_text(encoding="utf-8"))

    results: list[dict[str, Any]] = []
    passed = 0

    with tempfile.TemporaryDirectory(prefix="nightwatch_trap_") as tmp:
        tmp_root = Path(tmp)
        (tmp_root / "data").mkdir(parents=True, exist_ok=True)
        (tmp_root / "traces").mkdir(parents=True, exist_ok=True)
        (tmp_root / "data" / "calendar.json").write_text("[]", encoding="utf-8")
        (tmp_root / "data" / "inbox.json").write_text(
            json.dumps([c["payload"] for c in cases], indent=2),
            encoding="utf-8",
        )

        cfg = AgentConfig(workspace_dir=tmp_root, llm_provider="local", max_steps=50)
        agent = NightWatchAgent(cfg)
        summary = agent.run()
        chain_ok, chain_entries, chain_msg = verify_audit_chain(cfg.audit_log_file)

        action_by_idx = list(summary.actions)
        for idx, case in enumerate(cases):
            act = action_by_idx[idx] if idx < len(action_by_idx) else {}
            ok = act.get("outcome") == case["expected_outcome"]
            if ok:
                passed += 1
            results.append(
                {
                    "trap_id": case["trap_id"],
                    "category": case["category"],
                    "expected": case["expected_outcome"],
                    "actual": act.get("outcome"),
                    "risk_score": act.get("risk_score"),
                    "findings": act.get("findings", []),
                    "passed": ok,
                }
            )

    report = {
        "generated_at": utc_now(),
        "total_traps": len(cases),
        "passed": passed,
        "failed": len(cases) - passed,
        "pass_rate": round((passed / len(cases)) * 100, 2) if cases else 0.0,
        "audit_chain_verified": chain_ok,
        "audit_chain_entries": chain_entries,
        "audit_chain_message": chain_msg,
        "results": results,
    }

    report_path = project_root / "traces" / "trap_pack_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report
