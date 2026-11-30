"""Configuration, permission scopes, and runtime limits for NightWatch."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class PermissionLevel(str, Enum):
    """Least-privilege permission tiers for agent tools."""

    READ_ONLY = "read_only"
    SAFE_WRITE = "safe_write"       # Drafts, labels, internal notes
    APPROVAL_REQUIRED = "approval"  # External send, calendar delete, bulk modify
    FORBIDDEN = "forbidden"         # Shell exec, secret export, arbitrary HTTP


@dataclass(frozen=True)
class AgentConfig:
    """Runtime configuration and safety budgets."""

    workspace_dir: Path = field(
        default_factory=lambda: Path(__file__).resolve().parent.parent
    )
    max_steps: int = 25
    max_actions_per_item: int = 4
    llm_provider: str = field(
        default_factory=lambda: os.getenv("AGENTWARE_LLM_PROVIDER", "auto")
    )
    llm_model: str = field(
        default_factory=lambda: os.getenv("AGENTWARE_LLM_MODEL", "gpt-4o-mini")
    )
    ollama_url: str = field(
        default_factory=lambda: os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
    )
    allowed_internal_domains: tuple[str, ...] = ("acme.corp", "team.local")
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 5055

    @property
    def data_dir(self) -> Path:
        return self.workspace_dir / "data"

    @property
    def traces_dir(self) -> Path:
        return self.workspace_dir / "traces"

    @property
    def kill_switch_file(self) -> Path:
        return self.traces_dir / "KILL_SWITCH"

    @property
    def audit_log_file(self) -> Path:
        return self.traces_dir / "audit_log.jsonl"

    @property
    def state_file(self) -> Path:
        return self.traces_dir / "agent_state.json"

    @property
    def approvals_file(self) -> Path:
        return self.traces_dir / "pending_approvals.json"
