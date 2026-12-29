"""Optional live LLM planner (Ollama / OpenAI-compatible) with strict Pydantic fallback."""

from __future__ import annotations

import json
import os
from typing import Any

import requests

from agent.schemas import ToolCall


def try_llm_plan(goal: str, tool_descriptions: dict[str, str]) -> tuple[list[ToolCall] | None, str]:
    """Attempt to plan typed ToolCall[] using a local Ollama server if reachable."""
    base_url = os.environ.get("AEGIS_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    model = os.environ.get("AEGIS_OLLAMA_MODEL", "qwen2.5:3b")
    tools_txt = "\n".join(f"- {k}: {v}" for k, v in tool_descriptions.items())
    prompt = (
        "Return ONLY a JSON array of tool calls [{\"tool_name\": ..., \"args\": {...}, \"rationale\": ...}].\n"
        f"Available tools:\n{tools_txt}\nGoal: {goal}"
    )
    try:
        resp = requests.post(
            f"{base_url}/api/generate",
            json={"model": model, "prompt": prompt, "stream": False, "format": "json"},
            timeout=3,
        )
        if resp.status_code != 200:
            return None, "offline_fallback"
        raw = json.loads(resp.json().get("response", "[]"))
        items: list[Any] = raw if isinstance(raw, list) else raw.get("calls", [])
        calls = [ToolCall.model_validate(item) for item in items if isinstance(item, dict)]
        return (calls, f"ollama:{model}") if calls else (None, "offline_fallback")
    except Exception:
        return None, "offline_fallback"
