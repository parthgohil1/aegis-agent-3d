"""Strict Pydantic v2 schemas for AegisAgent 3D."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


Severity = Literal["low", "medium", "high", "critical"]
GuardrailAction = Literal["allow", "redact", "block", "confirm"]
SpanStatus = Literal["ok", "blocked", "retried", "error", "capped"]


class BudgetConfig(BaseModel):
    max_steps: int = Field(default=8, ge=1, le=20)
    max_cost_usd: float = Field(default=0.05, gt=0.0, le=5.0)
    max_retries: int = Field(default=2, ge=0, le=5)
    strict_guardrails: bool = True
    simulate_flaky_tool: bool = False
    planner_mode: Literal["offline", "llm"] = "offline"


class AgentRequest(BaseModel):
    goal: str = Field(min_length=2, max_length=2000)
    scenario_id: str | None = None
    budget: BudgetConfig = Field(default_factory=BudgetConfig)


class GuardrailVerdict(BaseModel):
    action: GuardrailAction
    risk_score: float = Field(ge=0.0, le=1.0)
    reasons: list[str] = Field(default_factory=list)
    redacted_fields: list[str] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)


class ToolCall(BaseModel):
    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    rationale: str = ""


class ToolResult(BaseModel):
    tool_name: str
    ok: bool
    output: Any = None
    error: str | None = None
    attempts: int = 1
    latency_ms: float = 0.0
    redacted: bool = False


class TraceSpan(BaseModel):
    span_id: str
    step_index: int
    phase: Literal["input_guard", "plan", "tool_guard", "tool_call", "output_guard", "final", "budget"]
    title: str
    tool_name: str | None = None
    status: SpanStatus = "ok"
    latency_ms: float = 0.0
    tokens: int = 0
    cost_usd: float = 0.0
    retry_attempt: int = 0
    guardrail: GuardrailVerdict | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class StructuredAnswer(BaseModel):
    status: Literal["completed", "blocked", "capped", "needs_confirmation", "error"]
    summary: str
    tools_used: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    safety_notes: list[str] = Field(default_factory=list)
    structured_payload: dict[str, Any] | None = None
    pending_action: dict[str, Any] | None = None


class BudgetState(BaseModel):
    steps_used: int = 0
    max_steps: int = 8
    total_tokens: int = 0
    cost_usd: float = 0.0
    max_cost_usd: float = 0.05
    retries_used: int = 0


class AgentRunResult(BaseModel):
    run_id: str
    goal: str
    answer: StructuredAnswer
    budget: BudgetState
    guardrail_summary: GuardrailVerdict
    spans: list[TraceSpan] = Field(default_factory=list)
    total_latency_ms: float = 0.0
    planner_mode: str = "deterministic_offline"
