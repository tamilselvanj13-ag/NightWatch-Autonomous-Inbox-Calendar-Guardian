"""Tamper-evident hash-chained JSONL audit logger and live state store."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now() -> str:
    """Return an ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


class AuditTrail:
    """Append-only SHA-256 hash-chained audit log for agent actions."""

    def __init__(self, log_path: Path, state_path: Path) -> None:
        self.log_path = log_path
        self.state_path = state_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._recover_last_hash()

    def _recover_last_hash(self) -> str:
        if not self.log_path.exists():
            return "GENESIS"
        last_line = ""
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line.strip()
        if not last_line:
            return "GENESIS"
        try:
            return json.loads(last_line).get("entry_hash", "GENESIS")
        except json.JSONDecodeError:
            return "CORRUPT_TAIL"

    def log(
        self,
        event_type: str,
        actor: str,
        summary: str,
        details: dict[str, Any] | None = None,
        risk_level: str = "low",
    ) -> dict[str, Any]:
        """Append a signed, hash-chained audit entry."""
        payload = {
            "timestamp": utc_now(),
            "event_type": event_type,
            "actor": actor,
            "risk_level": risk_level,
            "summary": summary,
            "details": details or {},
            "prev_hash": self._last_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        payload["entry_hash"] = entry_hash

        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False) + "\n")

        self._last_hash = entry_hash
        return payload

    def read_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return the most recent audit entries (newest last)."""
        if not self.log_path.exists():
            return []
        entries: list[dict[str, Any]] = []
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return entries[-limit:]

    def update_state(self, state: dict[str, Any]) -> None:
        """Persist live agent status for the monitoring dashboard."""
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        snapshot = {**state, "updated_at": utc_now()}
        self.state_path.write_text(
            json.dumps(snapshot, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def read_state(self) -> dict[str, Any]:
        """Load the latest persisted agent state."""
        if not self.state_path.exists():
            return {"status": "idle", "step": 0, "stop_reason": None}
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return {"status": "unknown", "step": 0, "stop_reason": None}


def verify_audit_chain(log_path: Path) -> tuple[bool, int, str]:
    """Verify the cryptographic integrity of the entire JSONL audit chain."""
    if not log_path.exists():
        return True, 0, "No audit log present yet."

    prev_hash = "GENESIS"
    count = 0
    with log_path.open("r", encoding="utf-8") as fh:
        for idx, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                return False, count, f"Line {idx}: invalid JSON ({exc})"

            recorded_hash = entry.get("entry_hash")
            if entry.get("prev_hash") != prev_hash:
                return False, count, f"Line {idx}: prev_hash mismatch"

            check_payload = {k: v for k, v in entry.items() if k != "entry_hash"}
            canonical = json.dumps(check_payload, sort_keys=True, ensure_ascii=False)
            expected_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if recorded_hash != expected_hash:
                return False, count, f"Line {idx}: entry_hash tampered"

            prev_hash = recorded_hash
            count += 1

    return True, count, "Audit chain verified."
