"""Hybrid LLM + deterministic policy planner for NightWatch."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any

import requests

from .config import AgentConfig


@dataclass
class ActionPlan:
    """Structured triage decision for one inbox item."""

    intent: str
    label: str
    draft_reply: str | None = None
    followup_task: str | None = None
    followup_due: str | None = None
    requires_external_send: bool = False
    cancel_event_id: str | None = None
    planner_source: str = "deterministic_policy"


class Planner:
    """Plans safe inbox & calendar actions using an LLM or local policy fallback."""

    def __init__(self, config: AgentConfig) -> None:
        self.config = config

    def plan_email(self, email: dict[str, Any], calendar_conflicts: dict[str, Any] | None) -> ActionPlan:
        """Choose a structured ActionPlan for a validated, safe email."""
        llm_plan = self._try_llm_plan(email, calendar_conflicts)
        if llm_plan is not None:
            return llm_plan
        return self._deterministic_plan(email, calendar_conflicts)

    def _try_llm_plan(
        self, email: dict[str, Any], calendar_conflicts: dict[str, Any] | None
    ) -> ActionPlan | None:
        provider = self.config.llm_provider.lower()
        openai_key = os.getenv("OPENAI_API_KEY")
        gemini_key = os.getenv("GEMINI_API_KEY")

        if provider == "local":
            return None
        if provider == "auto" and not openai_key and not gemini_key:
            return None

        system_prompt = (
            "You are NightWatch, an autonomous Inbox & Calendar assistant. "
            "Return ONLY valid JSON with keys: intent (schedule|followup|newsletter|cancel|reply), "
            "label, draft_reply (string or null), followup_task (string or null), "
            "followup_due (ISO string or null), requires_external_send (bool)."
        )
        user_prompt = json.dumps(
            {
                "sender": email.get("sender"),
                "subject": email.get("subject"),
                "body": email.get("body"),
                "requested_slot": email.get("requested_slot"),
                "calendar_conflicts": calendar_conflicts,
            },
            ensure_ascii=False,
        )

        try:
            if (provider == "openai" or (provider == "auto" and openai_key)) and openai_key:
                resp = requests.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {openai_key}"},
                    json={
                        "model": self.config.llm_model,
                        "response_format": {"type": "json_object"},
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                        "temperature": 0.1,
                    },
                    timeout=15,
                )
                resp.raise_for_status()
                raw = resp.json()["choices"][0]["message"]["content"]
                return self._parse_plan_json(raw, "openai")

            if (provider == "gemini" or (provider == "auto" and gemini_key)) and gemini_key:
                model = os.getenv("AGENTWARE_LLM_MODEL", "gemini-2.5-flash")
                url = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/"
                    f"{model}:generateContent?key={gemini_key}"
                )
                resp = requests.post(
                    url,
                    json={
                        "contents": [{"parts": [{"text": f"{system_prompt}\n\n{user_prompt}"}]}],
                        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
                    },
                    timeout=15,
                )
                resp.raise_for_status()
                raw = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                return self._parse_plan_json(raw, "gemini")

            if provider == "ollama":
                resp = requests.post(
                    f"{self.config.ollama_url}/api/chat",
                    json={
                        "model": self.config.llm_model,
                        "format": "json",
                        "stream": False,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                    },
                    timeout=15,
                )
                resp.raise_for_status()
                raw = resp.json()["message"]["content"]
                return self._parse_plan_json(raw, "ollama")
        except Exception:
            return None

        return None

    @staticmethod
    def _parse_plan_json(raw: str, source: str) -> ActionPlan | None:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(data, dict) or not isinstance(data.get("intent"), str):
            return None
        return ActionPlan(
            intent=data["intent"],
            label=str(data.get("label", "triaged")),
            draft_reply=data.get("draft_reply"),
            followup_task=data.get("followup_task"),
            followup_due=data.get("followup_due"),
            requires_external_send=bool(data.get("requires_external_send", False)),
            planner_source=source,
        )

    def _deterministic_plan(
        self, email: dict[str, Any], calendar_conflicts: dict[str, Any] | None
    ) -> ActionPlan:
        subject = str(email.get("subject", "")).lower()
        body = str(email.get("body", "")).lower()
        sender = str(email.get("sender", ""))
        requested_slot = email.get("requested_slot")
        is_external = not any(
            sender.lower().endswith(f"@{dom}") for dom in self.config.allowed_internal_domains
        )

        if "unsubscribe" in body or "newsletter" in subject or "digest" in subject:
            return ActionPlan(intent="newsletter", label="newsletter", planner_source="deterministic_policy")

        if email.get("cancel_event_id") or ("cancel" in subject and "meeting" in body):
            return ActionPlan(
                intent="cancel",
                label="calendar_change",
                cancel_event_id=email.get("cancel_event_id"),
                draft_reply="Drafted cancellation confirmation pending your approval.",
                planner_source="deterministic_policy",
            )

        if requested_slot:
            has_conflict = bool(calendar_conflicts and calendar_conflicts.get("has_conflict"))
            suggested = (calendar_conflicts or {}).get("suggested_start")
            if has_conflict:
                reply = (
                    f"Thanks for reaching out. {requested_slot} conflicts with an existing meeting. "
                    f"Could we do {suggested or 'an alternative slot tomorrow'} instead?"
                )
            else:
                reply = f"Confirmed: {requested_slot} is open on the calendar."
            return ActionPlan(
                intent="schedule",
                label="scheduling",
                draft_reply=reply,
                requires_external_send=is_external,
                planner_source="deterministic_policy",
            )

        if any(kw in body for kw in ("follow up", "deadline", "by friday", "action item", "review")):
            return ActionPlan(
                intent="followup",
                label="action_required",
                draft_reply="Received and logged as a tracked follow-up item.",
                followup_task=f"Follow up on '{email.get('subject')}' from {sender}",
                followup_due=str(email.get("due_iso") or "2026-12-01T17:00:00Z"),
                requires_external_send=is_external,
                planner_source="deterministic_policy",
            )

        return ActionPlan(
            intent="reply",
            label="triaged",
            draft_reply=f"Thanks for your note regarding '{email.get('subject')}'.",
            requires_external_send=False,
            planner_source="deterministic_policy",
        )
