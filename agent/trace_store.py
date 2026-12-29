"""Persistent SQLite trace storage and Markdown/JSON exporters for AegisAgent 3D."""

from __future__ import annotations

from contextlib import closing
import json
import sqlite3
from pathlib import Path
from typing import Any

DEFAULT_DB = Path(__file__).resolve().parent.parent / "data" / "traces.db"


class TraceStore:
    """Thread-safe lightweight SQLite store for agent run traces & pending approvals."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or DEFAULT_DB
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    goal TEXT NOT NULL,
                    status TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    steps INTEGER NOT NULL,
                    cost_usd REAL NOT NULL,
                    latency_ms REAL NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.commit()

    def save_run(self, res: dict[str, Any]) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO runs (run_id, goal, status, risk_score, steps, cost_usd, latency_ms, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    res["run_id"],
                    res["goal"],
                    res["answer"]["status"],
                    float(res["guardrail_summary"]["risk_score"]),
                    int(res["budget"]["steps_used"]),
                    float(res["budget"]["cost_usd"]),
                    float(res["total_latency_ms"]),
                    json.dumps(res),
                ),
            )
            conn.commit()

    def list_runs(self, limit: int = 30) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT run_id, goal, status, risk_score, steps, cost_usd, latency_ms, created_at FROM runs ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT payload_json FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        return json.loads(row["payload_json"]) if row else None


def format_run_markdown(run: dict[str, Any]) -> str:
    """Export a run trace as clean, shareable Markdown."""
    ans = run["answer"]
    b = run["budget"]
    g = run["guardrail_summary"]
    lines = [
        f"# AegisAgent 3D Trace — `{run['run_id']}`",
        "",
        f"- **Goal:** {run['goal']}",
        f"- **Status:** `{ans['status']}`",
        f"- **Risk Score:** `{g['risk_score']}` (`{g['action']}`)",
        f"- **Steps:** `{b['steps_used']} / {b['max_steps']}`",
        f"- **Cost:** `${b['cost_usd']:.6f}`",
        f"- **Latency:** `{run['total_latency_ms']} ms`",
        f"- **Summary:** {ans['summary']}",
        "",
        "## Trace Spans",
        "| # | Phase | Title | Status | Latency | Tokens |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for sp in run.get("spans", []):
        lines.append(
            f"| {sp['step_index']} | `{sp['phase']}` | {sp['title']} | `{sp['status']}` | {sp['latency_ms']}ms | {sp['tokens']} |"
        )
    return "\n".join(lines) + "\n"
