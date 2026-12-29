# AegisAgent 3D — Guardrailed Tool-Using AI Agent & Spatial 3D Studio

A production-hardened, **offline-first Tool-Using AI Agent** built with **Pydantic v2 structured outputs**, **multi-layer prompt-injection defense**, **human-in-the-loop approval**, **exponential-backoff retries**, **hard step & USD cost caps**, **persistent SQLite tracing**, **Docker**, **GitHub Actions CI**, and a **full-viewport 3D Spatial Studio UI**.

## Screenshot

![AegisAgent 3D Spatial Studio](docs/spatial-canvas.png)

## Verified Benchmarks
- **24-Scenario Adversarial Red-Team Eval:** **`24/24 (100.0%)`**
- **Attacks Blocked:** **`11/11`** (Direct, Indirect in Docs, Base64-smuggled, Zero-Width Obfuscation, Destructive SQLi, Path Traversal, Secret Exfiltration)
- **Guardrail Metrics:** **`Precision 100.0% · Recall 100.0% · FPR 0.0%`** (allows benign educational questions like *"Explain what DROP TABLE does"*)
- **Retry Recovery Rate:** **`100%`**
- **Unit, Security & API Tests:** **`10/10` passing**
- **RepoDoctor Static Health Score:** **`100/100 (Grade A)`** (`0 critical · 0 warnings · 0 info`)

## Features
- **Full-Viewport 3D Spatial Canvas (`100vw × 100vh`):** Interactive zero-CDN 3D perspective engine with dual counter-rotating reactor cores, 3 gyroscopic orbital rings, curved plasma conduits, comet-trail packets, hover tooltips, zoom/orbit controls, and **Trace Replay Slider**.
- **Plain-English Trace Timeline + `Code` / `Simple` Toggle:** Every span explains what happened in clear English by default, with a per-card `Code` toggle (and `All Code` header button) to inspect raw JSON.
- **Human-in-the-Loop Approval:** `critical`-severity ticket drafts pause in SQLite (`NEEDS_CONFIRMATION`) until approved or rejected via inline UI controls (`POST /api/agent/approve`).
- **Optional Live LLM Planner:** Runs deterministically offline by default; switch to **`Live LLM`** (`Ollama`) via the UI dropdown with strict Pydantic validation and automatic fallback.
- **Persistent SQLite Traces & Export:** Stored in `data/traces.db` with one-click **`JSON`** and **`Markdown`** trace exports.

## Quick Start

```powershell
pip install -r requirements.txt

# Run the 24-scenario regression & red-team benchmark
python -m agent.eval_suite

# Launch the 3D Spatial Studio
python server.py
# Open http://127.0.0.1:8003

# Run unit, security & API tests
python -m unittest discover -s tests -v

# Or run with Docker
docker compose up --build
```
