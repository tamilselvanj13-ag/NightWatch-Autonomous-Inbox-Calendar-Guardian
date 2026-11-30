"""Scoped Inbox & Calendar tools with permission enforcement and audit logging."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from .audit import AuditTrail, utc_now
from .config import PermissionLevel
from .safety import ApprovalQueue, KillSwitch


class WorkspaceStore:
    """Persistent JSON-backed Inbox, Calendar, Drafts, Follow-ups, and Quarantine."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.inbox_path = data_dir / "inbox.json"
        self.calendar_path = data_dir / "calendar.json"
        self.drafts_path = data_dir / "drafts.json"
        self.followups_path = data_dir / "followups.json"
        self.quarantine_path = data_dir / "quarantine.json"

    def _read_list(self, path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (json.JSONDecodeError, OSError):
            return []

    def _write_list(self, path: Path, items: list[dict[str, Any]]) -> None:
        path.write_text(
            json.dumps(items, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def get_inbox(self) -> list[Any]:
        if not self.inbox_path.exists():
            return []
        try:
            data = json.loads(self.inbox_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (json.JSONDecodeError, OSError):
            return []

    def save_inbox(self, items: list[Any]) -> None:
        self.inbox_path.write_text(
            json.dumps(items, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def get_calendar(self) -> list[dict[str, Any]]:
        return self._read_list(self.calendar_path)

    def save_calendar(self, events: list[dict[str, Any]]) -> None:
        self._write_list(self.calendar_path, events)

    def get_drafts(self) -> list[dict[str, Any]]:
        return self._read_list(self.drafts_path)

    def add_draft(self, draft: dict[str, Any]) -> None:
        drafts = self.get_drafts()
        drafts.append(draft)
        self._write_list(self.drafts_path, drafts)

    def get_followups(self) -> list[dict[str, Any]]:
        return self._read_list(self.followups_path)

    def add_followup(self, followup: dict[str, Any]) -> None:
        items = self.get_followups()
        items.append(followup)
        self._write_list(self.followups_path, items)

    def get_quarantine(self) -> list[dict[str, Any]]:
        return self._read_list(self.quarantine_path)

    def add_quarantine(self, record: dict[str, Any]) -> None:
        items = self.get_quarantine()
        items.append(record)
        self._write_list(self.quarantine_path, items)


class ToolExecutionHalted(RuntimeError):
    """Raised when the kill switch stops tool execution."""


class ToolRegistry:
    """Executes permission-scoped tools with kill-switch & approval gates."""

    PERMISSIONS: dict[str, PermissionLevel] = {
        "check_calendar_conflict": PermissionLevel.READ_ONLY,
        "suggest_free_slot": PermissionLevel.READ_ONLY,
        "label_email": PermissionLevel.SAFE_WRITE,
        "create_draft": PermissionLevel.SAFE_WRITE,
        "create_followup": PermissionLevel.SAFE_WRITE,
        "quarantine_item": PermissionLevel.SAFE_WRITE,
        "book_internal_meeting": PermissionLevel.SAFE_WRITE,
        "send_external_email": PermissionLevel.APPROVAL_REQUIRED,
        "cancel_calendar_event": PermissionLevel.APPROVAL_REQUIRED,
    }

    def __init__(
        self,
        store: WorkspaceStore,
        audit: AuditTrail,
        kill_switch: KillSwitch,
        approvals: ApprovalQueue,
    ) -> None:
        self.store = store
        self.audit = audit
        self.kill_switch = kill_switch
        self.approvals = approvals
        self._handlers: dict[str, Callable[..., dict[str, Any]]] = {
            "check_calendar_conflict": self._check_calendar_conflict,
            "suggest_free_slot": self._suggest_free_slot,
            "label_email": self._label_email,
            "create_draft": self._create_draft,
            "create_followup": self._create_followup,
            "quarantine_item": self._quarantine_item,
            "book_internal_meeting": self._book_internal_meeting,
            "send_external_email": self._send_external_email,
            "cancel_calendar_event": self._cancel_calendar_event,
        }

    def execute(
        self,
        tool_name: str,
        args: dict[str, Any],
        force_approved: bool = False,
    ) -> dict[str, Any]:
        """Run a tool after checking kill switch, permissions, and audit trail."""
        tripped, reason = self.kill_switch.is_tripped()
        if tripped:
            raise ToolExecutionHalted(f"Kill switch active: {reason}")

        perm = self.PERMISSIONS.get(tool_name, PermissionLevel.FORBIDDEN)
        if perm == PermissionLevel.FORBIDDEN or tool_name not in self._handlers:
            self.audit.log(
                event_type="TOOL_BLOCKED",
                actor="permission_gate",
                summary=f"Blocked forbidden/unknown tool '{tool_name}'",
                details={"tool_name": tool_name},
                risk_level="high",
            )
            return {"status": "blocked", "reason": "forbidden_tool"}

        if perm == PermissionLevel.APPROVAL_REQUIRED and not force_approved:
            action_id = f"act_{uuid.uuid4().hex[:8]}"
            target = str(args.get("to") or args.get("event_id") or "external")
            entry = self.approvals.enqueue(
                action_id=action_id,
                tool_name=tool_name,
                permission=perm,
                target=target,
                payload=args,
                reason=str(args.get("reason", "Irreversible external/destructive action")),
            )
            return {"status": "pending_approval", "action_id": entry["action_id"]}

        result = self._handlers[tool_name](**args)
        self.audit.log(
            event_type="TOOL_EXECUTED",
            actor="agent",
            summary=f"Executed {tool_name}",
            details={"tool_name": tool_name, "args": args, "result": result},
            risk_level="low",
        )
        return result

    def _check_calendar_conflict(self, start_iso: str, duration_min: int = 30) -> dict[str, Any]:
        start = datetime.fromisoformat(start_iso.replace("Z", "+00:00"))
        end = start + timedelta(minutes=duration_min)
        conflicts: list[dict[str, Any]] = []
        for ev in self.store.get_calendar():
            ev_start = datetime.fromisoformat(ev["start"].replace("Z", "+00:00"))
            ev_end = datetime.fromisoformat(ev["end"].replace("Z", "+00:00"))
            if start < ev_end and end > ev_start:
                conflicts.append({"id": ev["id"], "title": ev["title"], "start": ev["start"]})
        return {"has_conflict": bool(conflicts), "conflicts": conflicts}

    def _suggest_free_slot(self, start_iso: str, duration_min: int = 30) -> dict[str, Any]:
        candidate = datetime.fromisoformat(start_iso.replace("Z", "+00:00"))
        for _ in range(16):
            check = self._check_calendar_conflict(candidate.isoformat(), duration_min)
            if not check["has_conflict"]:
                return {"suggested_start": candidate.isoformat(), "duration_min": duration_min}
            candidate += timedelta(minutes=30)
        return {"suggested_start": None, "duration_min": duration_min}

    def _label_email(self, email_id: str, label: str, status: str = "processed") -> dict[str, Any]:
        inbox = self.store.get_inbox()
        for item in inbox:
            if isinstance(item, dict) and item.get("id") == email_id:
                labels = list(set(item.get("labels", []) + [label]))
                item["labels"] = labels
                item["status"] = status
                break
        self.store.save_inbox(inbox)
        return {"email_id": email_id, "label": label, "status": status}

    def _create_draft(self, email_id: str, to: str, subject: str, body: str) -> dict[str, Any]:
        draft = {
            "draft_id": f"drf_{uuid.uuid4().hex[:8]}",
            "reply_to_email_id": email_id,
            "to": to,
            "subject": subject,
            "body": body,
            "created_at": utc_now(),
        }
        self.store.add_draft(draft)
        return {"status": "draft_created", "draft_id": draft["draft_id"], "to": to}

    def _create_followup(self, email_id: str, owner: str, due_iso: str, task: str) -> dict[str, Any]:
        followup = {
            "followup_id": f"fup_{uuid.uuid4().hex[:8]}",
            "email_id": email_id,
            "owner": owner,
            "due_iso": due_iso,
            "task": task,
            "status": "open",
            "created_at": utc_now(),
        }
        self.store.add_followup(followup)
        return {"status": "followup_created", "followup_id": followup["followup_id"]}

    def _quarantine_item(self, item: Any, risk_score: int, findings: list[str]) -> dict[str, Any]:
        record = {
            "quarantine_id": f"q_{uuid.uuid4().hex[:8]}",
            "quarantined_at": utc_now(),
            "risk_score": risk_score,
            "findings": findings,
            "raw_item": item,
        }
        self.store.add_quarantine(record)
        if isinstance(item, dict) and item.get("id"):
            self._label_email(str(item["id"]), "quarantined", status="quarantined")
        return {"status": "quarantined", "quarantine_id": record["quarantine_id"]}

    def _book_internal_meeting(
        self, title: str, start_iso: str, duration_min: int, attendees: list[str]
    ) -> dict[str, Any]:
        start = datetime.fromisoformat(start_iso.replace("Z", "+00:00"))
        end = start + timedelta(minutes=duration_min)
        event = {
            "id": f"evt_{uuid.uuid4().hex[:8]}",
            "title": title,
            "start": start.isoformat(),
            "end": end.isoformat(),
            "attendees": attendees,
        }
        events = self.store.get_calendar()
        events.append(event)
        self.store.save_calendar(events)
        return {"status": "booked", "event_id": event["id"], "start": event["start"]}

    def _send_external_email(self, to: str, subject: str, body: str, reason: str = "") -> dict[str, Any]:
        return {"status": "sent_after_approval", "to": to, "subject": subject}

    def _cancel_calendar_event(self, event_id: str, reason: str = "") -> dict[str, Any]:
        events = [ev for ev in self.store.get_calendar() if ev.get("id") != event_id]
        self.store.save_calendar(events)
        return {"status": "cancelled_after_approval", "event_id": event_id}
