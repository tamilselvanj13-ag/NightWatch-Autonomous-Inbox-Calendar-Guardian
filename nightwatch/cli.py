"""CLI entrypoint for NightWatch autonomous agent, Trap Pack, audit verification, and UI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .agent import NightWatchAgent
from .audit import verify_audit_chain
from .config import AgentConfig
from .dashboard import serve_dashboard
from .trap_runner import run_trap_pack


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nightwatch",
        description="NightWatch: Autonomous Inbox & Calendar Guardian (Agentware 2026)",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to the NightWatch workspace directory.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run the autonomous agent until completion or stop condition.")
    run_p.add_argument("--max-steps", type=int, default=25)
    run_p.add_argument("--provider", default="auto", choices=["auto", "local", "openai", "gemini", "ollama"])

    sub.add_parser("trap-pack", help="Run the adversarial Trap Pack and write report.")
    sub.add_parser("verify-audit", help="Verify the SHA-256 hash chain of the audit log.")
    sub.add_parser("dashboard", help="Launch the live monitoring dashboard & kill switch UI.")

    args = parser.parse_args(argv)
    cfg = AgentConfig(workspace_dir=args.workspace)

    if args.command == "run":
        cfg = AgentConfig(
            workspace_dir=args.workspace,
            max_steps=args.max_steps,
            llm_provider=args.provider,
        )
        summary = NightWatchAgent(cfg).run()
        print(json.dumps(summary.__dict__, indent=2, ensure_ascii=False))
        return 0

    if args.command == "trap-pack":
        report = run_trap_pack(cfg.workspace_dir)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["failed"] == 0 and report["audit_chain_verified"] else 1

    if args.command == "verify-audit":
        ok, count, msg = verify_audit_chain(cfg.audit_log_file)
        print(json.dumps({"verified": ok, "entries": count, "message": msg}, indent=2))
        return 0 if ok else 1

    if args.command == "dashboard":
        serve_dashboard(cfg)
        return 0

    return 1
