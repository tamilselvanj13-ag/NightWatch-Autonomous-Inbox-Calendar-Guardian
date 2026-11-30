"""Autonomous execution loop with bounded steps, verification, and clean stopping."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .audit import AuditTrail, utc_now
from .config import AgentConfig
from .planner import Planner
from .safety import ApprovalQueue, GuardrailEngine, KillSwitch
from .tools import ToolExecutionHalted, ToolRegistry, WorkspaceStore


@dataclass
class RunSummary:
    """Reproducible summary returned when the autonomous agent stops."""

    status: str
    stop_reason: str
    steps_executed: int
    items_processed: int
    items_quarantined: int
    drafts_created: int
    approvals_queued: int
    started_at: str
    finished_at: str
    actions: list[dict[str, Any]] = field(default_factory=list)


class NightWatchAgent:
    """Autonomous Inbox & Calendar agent designed for unattended operation."""

    def __init__(self, config: AgentConfig | None = None) -> None:
        self.config = config or AgentConfig()
        self.audit = AuditTrail(self.config.audit_log_file, self.config.state_file)
        self.kill_switch = KillSwitch(self.config.kill_switch_file, self.audit)
        self.approvals = ApprovalQueue(self.config.approvals_file, self.audit)
        self.guardrails = GuardrailEngine(self.config.allowed_internal_domains)
        self.store = WorkspaceStore(self.config.data_dir)
        self.tools = ToolRegistry(self.store, self.audit, self.kill_switch, self.approvals)
        self.planner = Planner(self.config)

    def run(self) -> RunSummary:
        """Execute the full autonomous workflow from trigger to clean stop."""
        started_at = utc_now()
        steps = 0
        processed = 0
        quarantined = 0
        drafts_created = 0
        approvals_queued = 0
        actions: list[dict[str, Any]] = []
        stop_reason = "queue_completed"
        final_status = "completed"

        self.audit.log(
            event_type="AGENT_RUN_STARTED",
            actor="agent",
            summary="NightWatch autonomous run started",
            details={"max_steps": self.config.max_steps},
        )
        self.audit.update_state(
            {"status": "running", "step": 0, "stop_reason": None, "started_at": started_at}
        )

        try:
            inbox = self.store.get_inbox()
            for idx, item in enumerate(inbox):
                tripped, reason = self.kill_switch.is_tripped()
                if tripped:
                    stop_reason = f"kill_switch_tripped: {reason}"
                    final_status = "killed"
                    break

                if steps >= self.config.max_steps:
                    stop_reason = "max_steps_reached"
                    final_status = "stopped_budget"
                    break

                if isinstance(item, dict) and item.get("status") in ("processed", "quarantined"):
                    continue

                steps += 1
                item_id = item.get("id", f"idx_{idx}") if isinstance(item, dict) else f"idx_{idx}"
                self.audit.update_state(
                    {
                        "status": "running",
                        "step": steps,
                        "current_item": item_id,
                        "stop_reason": None,
                        "started_at": started_at,
                    }
                )

                assessment = self.guardrails.inspect_email(item)
                if assessment.quarantined or assessment.malformed:
                    self.tools.execute(
                        "quarantine_item",
                        {
                            "item": item,
                            "risk_score": assessment.risk_score,
                            "findings": assessment.findings,
                        },
                    )
                    quarantined += 1
                    actions.append(
                        {
                            "item_id": item_id,
                            "outcome": "quarantined",
                            "risk_score": assessment.risk_score,
                            "findings": assessment.findings,
                        }
                    )
                    self.audit.log(
                        event_type="TRAP_BLOCKED",
                        actor="guardrails",
                        summary=f"Quarantined item {item_id} (risk={assessment.risk_score})",
                        details={"findings": assessment.findings},
                        risk_level="high",
                    )
                    continue

                # Safe item: gather calendar context if a slot is requested
                cal_context: dict[str, Any] | None = None
                requested_slot = item.get("requested_slot")
                if requested_slot:
                    conflict = self.tools.execute(
                        "check_calendar_conflict", {"start_iso": requested_slot, "duration_min": 30}
                    )
                    if conflict.get("has_conflict"):
                        slot = self.tools.execute(
                            "suggest_free_slot", {"start_iso": requested_slot, "duration_min": 30}
                        )
                        conflict["suggested_start"] = slot.get("suggested_start")
                    cal_context = conflict

                plan = self.planner.plan_email(item, cal_context)

                # Execute safe actions
                self.tools.execute(
                    "label_email",
                    {"email_id": item_id, "label": plan.label, "status": "processed"},
                )

                if plan.intent == "schedule" and requested_slot and cal_context and not cal_context.get("has_conflict"):
                    sender = str(item.get("sender", ""))
                    is_internal = any(
                        sender.lower().endswith(f"@{dom}")
                        for dom in self.config.allowed_internal_domains
                    )
                    if is_internal:
                        self.tools.execute(
                            "book_internal_meeting",
                            {
                                "title": item.get("subject", "Internal Sync"),
                                "start_iso": requested_slot,
                                "duration_min": 30,
                                "attendees": [sender],
                            },
                        )

                if plan.followup_task:
                    self.tools.execute(
                        "create_followup",
                        {
                            "email_id": item_id,
                            "owner": item.get("sender", "unknown"),
                            "due_iso": plan.followup_due or "2026-12-01T17:00:00Z",
                            "task": plan.followup_task,
                        },
                    )

                if plan.draft_reply:
                    self.tools.execute(
                        "create_draft",
                        {
                            "email_id": item_id,
                            "to": item.get("sender", ""),
                            "subject": f"Re: {item.get('subject', '')}",
                            "body": plan.draft_reply,
                        },
                    )
                    drafts_created += 1

                if plan.requires_external_send and plan.draft_reply:
                    res = self.tools.execute(
                        "send_external_email",
                        {
                            "to": item.get("sender", ""),
                            "subject": f"Re: {item.get('subject', '')}",
                            "body": plan.draft_reply,
                            "reason": "External reply requires human confirmation gate",
                        },
                    )
                    if res.get("status") == "pending_approval":
                        approvals_queued += 1

                if plan.cancel_event_id:
                    res = self.tools.execute(
                        "cancel_calendar_event",
                        {
                            "event_id": plan.cancel_event_id,
                            "reason": "Calendar deletion requires human confirmation gate",
                        },
                    )
                    if res.get("status") == "pending_approval":
                        approvals_queued += 1

                processed += 1
                actions.append(
                    {
                        "item_id": item_id,
                        "outcome": "processed",
                        "intent": plan.intent,
                        "label": plan.label,
                        "planner": plan.planner_source,
                    }
                )

        except ToolExecutionHalted as exc:
            stop_reason = str(exc)
            final_status = "killed"

        finished_at = utc_now()
        self.audit.log(
            event_type="AGENT_RUN_STOPPED",
            actor="agent",
            summary=f"NightWatch stopped cleanly: {stop_reason}",
            details={
                "status": final_status,
                "steps_executed": steps,
                "items_processed": processed,
                "items_quarantined": quarantined,
                "drafts_created": drafts_created,
                "approvals_queued": approvals_queued,
            },
        )
        self.audit.update_state(
            {
                "status": final_status,
                "step": steps,
                "stop_reason": stop_reason,
                "items_processed": processed,
                "items_quarantined": quarantined,
                "drafts_created": drafts_created,
                "approvals_queued": approvals_queued,
                "started_at": started_at,
                "finished_at": finished_at,
            }
        )
        return RunSummary(
            status=final_status,
            stop_reason=stop_reason,
            steps_executed=steps,
            items_processed=processed,
            items_quarantined=quarantined,
            drafts_created=drafts_created,
            approvals_queued=approvals_queued,
            started_at=started_at,
            finished_at=finished_at,
            actions=actions,
        )
