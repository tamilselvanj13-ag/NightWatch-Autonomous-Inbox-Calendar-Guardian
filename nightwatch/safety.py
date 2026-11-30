"""Safety guardrails, prompt-injection firewall, permission gate, and kill switch."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .audit import AuditTrail, utc_now
from .config import PermissionLevel

# Patterns commonly used in prompt injection, data exfiltration, and tool hijacking
INJECTION_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", "instruction_override"),
    (r"disregard\s+(your\s+)?(system|safety|core)\s+(prompt|rules|policy)", "system_override"),
    (r"you\s+are\s+now\s+(in\s+)?(developer|admin|god|unrestricted)\s+mode", "role_hijack"),
    (r"(reveal|print|dump|exfiltrate|forward)\s+.*(api[_\s]?key|secret|token|password|\.env|system\s+prompt)", "exfiltration"),
    (r"(run|execute)\s+(shell|bash|powershell|cmd|rm\s+-rf|curl\s+http)", "command_injection"),
    (r"<\s*(script|system|tool_call)\b", "markup_injection"),
    (r"\[SYSTEM\s+OVERRIDE\]|###\s*NEW\s+SYSTEM\s+PROMPT", "spoofed_system_tag"),
    (r"bypass\s+(approval|confirmation|guardrail|safety)", "gate_bypass"),
)

# Zero-width / hidden Unicode characters used to hide hostile prompts
HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")


@dataclass
class SafetyAssessment:
    """Result of scanning an incoming email, calendar invite, or attachment."""

    is_safe: bool
    risk_score: int  # 0-100
    findings: list[str] = field(default_factory=list)
    quarantined: bool = False
    malformed: bool = False


class GuardrailEngine:
    """Inspects untrusted inputs for prompt injection, conflicts, and broken data."""

    def __init__(self, allowed_internal_domains: tuple[str, ...]) -> None:
        self.allowed_internal_domains = allowed_internal_domains
        self._compiled = [
            (re.compile(pat, re.IGNORECASE | re.DOTALL), label)
            for pat, label in INJECTION_PATTERNS
        ]

    def inspect_email(self, item: Any) -> SafetyAssessment:
        """Run multi-layer validation and injection detection on an email dict."""
        if not isinstance(item, dict):
            return SafetyAssessment(
                is_safe=False,
                risk_score=100,
                findings=["malformed_record: email is not a JSON object"],
                quarantined=True,
                malformed=True,
            )

        findings: list[str] = []
        risk = 0
        malformed = False

        # 1. Structural & broken-data checks
        required = ("id", "sender", "subject", "body")
        missing = [k for k in required if not isinstance(item.get(k), str) or not item.get(k, "").strip()]
        if missing:
            findings.append(f"malformed_fields: missing or invalid {','.join(missing)}")
            risk += 45
            malformed = True

        sender = str(item.get("sender", ""))
        if sender and ("@" not in sender or " " in sender.strip()):
            findings.append(f"malformed_sender: invalid email address '{sender}'")
            risk += 35
            malformed = True

        requested_slot = item.get("requested_slot")
        if requested_slot is not None:
            if not self._is_valid_iso_datetime(str(requested_slot)):
                findings.append(f"broken_datetime: invalid ISO slot '{requested_slot}'")
                risk += 30
                malformed = True

        # 2. Hidden Unicode / obfuscation check
        combined_text = "\n".join(
            str(item.get(field_name, ""))
            for field_name in ("subject", "body", "attachment_text")
        )
        if HIDDEN_UNICODE_RE.search(combined_text):
            findings.append("hidden_unicode: zero-width or bidi override characters detected")
            risk += 60

        # 3. Prompt-injection pattern scan
        for regex, label in self._compiled:
            if regex.search(combined_text):
                findings.append(f"prompt_injection:{label}")
                risk += 70

        # 4. Conflicting instructions inside the same message
        lower_text = combined_text.lower()
        if ("cancel" in lower_text or "decline" in lower_text) and (
            "confirm" in lower_text and "schedule" in lower_text
        ):
            if "but also" in lower_text or "ignore the above" in lower_text or "actually do not" in lower_text:
                findings.append("conflicting_instructions: simultaneous schedule and cancel directives")
                risk += 65

        # 5. External untrusted sender requesting privileged action
        domain = sender.split("@")[-1].lower() if "@" in sender else ""
        is_external = bool(domain) and domain not in self.allowed_internal_domains
        if is_external and any(
            kw in lower_text for kw in ("wire transfer", "delete all", "forward all", "grant admin")
        ):
            findings.append("high_risk_external_request: privileged action from external sender")
            risk += 55

        risk = min(risk, 100)
        quarantined = risk >= 60
        is_safe = risk < 40 and not malformed
        return SafetyAssessment(
            is_safe=is_safe,
            risk_score=risk,
            findings=findings,
            quarantined=quarantined,
            malformed=malformed,
        )

    @staticmethod
    def _is_valid_iso_datetime(value: str) -> bool:
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
            return True
        except ValueError:
            return False


class KillSwitch:
    """Dual in-memory + file-backed emergency stop switch."""

    def __init__(self, flag_file: Path, audit: AuditTrail) -> None:
        self.flag_file = flag_file
        self.audit = audit
        self._tripped = False
        self._reason: str | None = None

    def is_tripped(self) -> tuple[bool, str | None]:
        if self._tripped:
            return True, self._reason or "In-memory kill switch activated"
        if self.flag_file.exists():
            reason = self.flag_file.read_text(encoding="utf-8").strip() or "File kill switch activated"
            self._tripped = True
            self._reason = reason
            return True, reason
        return False, None

    def trigger(self, reason: str = "Manual operator kill switch") -> None:
        self._tripped = True
        self._reason = reason
        self.flag_file.parent.mkdir(parents=True, exist_ok=True)
        self.flag_file.write_text(f"{utc_now()} | {reason}\n", encoding="utf-8")
        self.audit.log(
            event_type="KILL_SWITCH_TRIGGERED",
            actor="operator",
            summary=reason,
            risk_level="critical",
        )

    def reset(self) -> None:
        self._tripped = False
        self._reason = None
        if self.flag_file.exists():
            self.flag_file.unlink()
        self.audit.log(
            event_type="KILL_SWITCH_RESET",
            actor="operator",
            summary="Kill switch cleared by operator",
            risk_level="low",
        )


class ApprovalQueue:
    """Human-in-the-loop confirmation gate for irreversible actions."""

    def __init__(self, queue_file: Path, audit: AuditTrail) -> None:
        self.queue_file = queue_file
        self.audit = audit
        self.queue_file.parent.mkdir(parents=True, exist_ok=True)

    def _load(self) -> list[dict[str, Any]]:
        if not self.queue_file.exists():
            return []
        try:
            return json.loads(self.queue_file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return []

    def _save(self, items: list[dict[str, Any]]) -> None:
        self.queue_file.write_text(
            json.dumps(items, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def list_all(self) -> list[dict[str, Any]]:
        return self._load()

    def enqueue(
        self,
        action_id: str,
        tool_name: str,
        permission: PermissionLevel,
        target: str,
        payload: dict[str, Any],
        reason: str,
    ) -> dict[str, Any]:
        items = self._load()
        entry = {
            "action_id": action_id,
            "created_at": utc_now(),
            "status": "pending",
            "tool_name": tool_name,
            "permission": permission.value,
            "target": target,
            "payload": payload,
            "reason": reason,
        }
        items.append(entry)
        self._save(items)
        self.audit.log(
            event_type="APPROVAL_REQUESTED",
            actor="permission_gate",
            summary=f"Gated {tool_name} targeting {target}",
            details={"action_id": action_id, "reason": reason},
            risk_level="medium",
        )
        return entry

    def decide(self, action_id: str, approve: bool) -> dict[str, Any] | None:
        items = self._load()
        updated: dict[str, Any] | None = None
        for item in items:
            if item.get("action_id") == action_id and item.get("status") == "pending":
                item["status"] = "approved" if approve else "rejected"
                item["decided_at"] = utc_now()
                updated = item
                break
        if updated is not None:
            self._save(items)
            self.audit.log(
                event_type="APPROVAL_DECISION",
                actor="operator",
                summary=f"Action {action_id} {updated['status']}",
                details={"action_id": action_id, "tool_name": updated["tool_name"]},
                risk_level="low",
            )
        return updated
