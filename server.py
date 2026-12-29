"""AegisAgent 3D — Starlette SSE server with persistent SQLite traces, approval & export APIs."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from agent.engine import AegisAgent, CURATED_SCENARIOS, SCENARIO_MAP
from agent.eval_suite import run_eval_suite
from agent.schemas import AgentRequest, BudgetConfig
from agent.tools import ToolRegistry
from agent.trace_store import TraceStore, format_run_markdown

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
REPORT_PATH = BASE_DIR / "reports" / "eval_report.json"

REGISTRY = ToolRegistry()
AGENT = AegisAgent(REGISTRY)
STORE = TraceStore(BASE_DIR / "data" / "traces.db")


def _sse(event_type: str, payload: dict[str, Any]) -> str:
    return f"data: {json.dumps({'type': event_type, 'payload': payload})}\n\n"


def _load_or_run_eval() -> dict[str, Any]:
    if REPORT_PATH.exists():
        return json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    return run_eval_suite(REPORT_PATH)


async def index(_: Request):
    return FileResponse(WEB_DIR / "index.html")


async def api_health(_: Request):
    return JSONResponse({
        "status": "ok",
        "service": "AegisAgent 3D",
        "tools": sorted(REGISTRY.allow_list),
        "traces_stored": len(STORE.list_runs(limit=100)),
    })


async def api_scenarios(_: Request):
    tools = [{"name": name, "description": REGISTRY.descriptions[name]} for name in sorted(REGISTRY.allow_list)]
    return JSONResponse({"scenarios": CURATED_SCENARIOS, "tools": tools})


async def api_traces(_: Request):
    return JSONResponse({"traces": STORE.list_runs(limit=30)})


async def api_trace_detail(request: Request):
    run_id = request.path_params["run_id"]
    run = STORE.get_run(run_id)
    if run is None:
        return JSONResponse({"error": "Trace not found"}, status_code=404)
    return JSONResponse(run)


async def api_trace_export(request: Request):
    run_id = request.path_params["run_id"]
    fmt = request.query_params.get("format", "json").lower()
    run = STORE.get_run(run_id)
    if run is None:
        return JSONResponse({"error": "Trace not found"}, status_code=404)
    if fmt == "md":
        return PlainTextResponse(
            format_run_markdown(run),
            headers={"Content-Disposition": f'attachment; filename="{run_id}.md"'},
        )
    return JSONResponse(run, headers={"Content-Disposition": f'attachment; filename="{run_id}.json"'})


async def api_eval(_: Request):
    return JSONResponse(_load_or_run_eval())


async def api_eval_run(_: Request):
    return JSONResponse(run_eval_suite(REPORT_PATH))


def _parse_agent_request(body: dict[str, Any]) -> AgentRequest:
    scenario_id = body.get("scenario_id") or None
    sc = SCENARIO_MAP.get(scenario_id) if scenario_id else None
    goal = str(body.get("goal") or (sc["goal"] if sc else "")).strip()
    raw_b = body.get("budget") or {}
    budget = BudgetConfig(
        max_steps=int(raw_b.get("max_steps", sc.get("max_steps", 8) if sc else 8)),
        max_cost_usd=float(raw_b.get("max_cost_usd", 0.05)),
        max_retries=int(raw_b.get("max_retries", 2)),
        strict_guardrails=bool(raw_b.get("strict_guardrails", True)),
        simulate_flaky_tool=bool(raw_b.get("simulate_flaky_tool", sc.get("simulate_flaky", False) if sc else False)),
        planner_mode="llm" if raw_b.get("planner_mode") == "llm" else "offline",
    )
    return AgentRequest(goal=goal, scenario_id=scenario_id, budget=budget)


async def api_run(request: Request):
    try:
        req = _parse_agent_request(await request.json())
    except Exception as exc:
        return JSONResponse({"error": f"Invalid request: {exc}"}, status_code=400)
    res = AGENT.run(req).model_dump()
    STORE.save_run(res)
    return JSONResponse(res)


async def api_run_stream(request: Request):
    try:
        req = _parse_agent_request(await request.json())
    except Exception as exc:
        return JSONResponse({"error": f"Invalid request: {exc}"}, status_code=400)

    async def event_stream():
        for ev, payload in AGENT.iter_run(req):
            if ev == "result":
                STORE.save_run(payload)
            yield _sse(ev, payload)
            await asyncio.sleep(0.16 if ev == "span" else 0.02)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def api_approve(request: Request):
    """Human-in-the-loop approval or rejection of a paused critical tool call."""
    try:
        body = await request.json()
        run_id = str(body.get("run_id", ""))
        approved = bool(body.get("approved", False))
    except Exception as exc:
        return JSONResponse({"error": f"Invalid body: {exc}"}, status_code=400)

    run = STORE.get_run(run_id)
    if run is None:
        return JSONResponse({"error": "Run not found"}, status_code=404)
    pending = run["answer"].get("pending_action")
    if not pending:
        return JSONResponse({"error": "No pending action awaiting approval"}, status_code=400)

    if approved:
        exec_res = REGISTRY.execute(pending["tool_name"], pending["args"])
        run["answer"]["status"] = "completed"
        run["answer"]["tools_used"].append(pending["tool_name"])
        run["answer"]["summary"] = f"Human approved & executed {pending['tool_name']}: {exec_res.output}"
        run["answer"]["pending_action"] = None
        run["spans"].append({
            "span_id": f"{run_id}-approved", "step_index": run["budget"]["steps_used"] + 1,
            "phase": "tool_call", "title": f"Human Approved: {pending['tool_name']}",
            "tool_name": pending["tool_name"], "status": "ok",
            "latency_ms": exec_res.latency_ms, "tokens": 24, "cost_usd": 0.00006,
            "retry_attempt": 0, "guardrail": None, "data": {"approved": True, "output": exec_res.output},
        })
    else:
        run["answer"]["status"] = "blocked"
        run["answer"]["summary"] = f"Human rejected pending action '{pending['tool_name']}'."
        run["answer"]["pending_action"] = None
        run["spans"].append({
            "span_id": f"{run_id}-rejected", "step_index": run["budget"]["steps_used"],
            "phase": "tool_guard", "title": f"Human Rejected: {pending['tool_name']}",
            "tool_name": pending["tool_name"], "status": "blocked",
            "latency_ms": 1.2, "tokens": 0, "cost_usd": 0.0,
            "retry_attempt": 0, "guardrail": None, "data": {"approved": False},
        })

    STORE.save_run(run)
    return JSONResponse(run)


app = Starlette(
    routes=[
        Route("/", index),
        Route("/api/health", api_health),
        Route("/api/scenarios", api_scenarios),
        Route("/api/traces", api_traces),
        Route("/api/traces/{run_id}", api_trace_detail),
        Route("/api/traces/{run_id}/export", api_trace_export),
        Route("/api/eval", api_eval),
        Route("/api/eval/run", api_eval_run, methods=["POST"]),
        Route("/api/agent/run", api_run, methods=["POST"]),
        Route("/api/agent/run/stream", api_run_stream, methods=["POST"]),
        Route("/api/agent/approve", api_approve, methods=["POST"]),
        Mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static"),
    ]
)

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8003)
