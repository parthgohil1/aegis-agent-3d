const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const state = {
  scenarios: [],
  tools: [],
  selectedScenarioId: null,
  diving: false,
  autoOrbit: true,
  rotY: -0.35,
  rotX: 0.34,
  zoom: 1.0,
  dragging: false,
  lastX: 0,
  lastY: 0,
  packets: [],
  shockwaves: [],
  nodeStates: {},
  projectedNodes: [],
  clock: 0,
  lastRunId: null,
  lastSpans: [],
  showAllCode: false,
};

/* ---------- 3D Spatial Architecture Nodes (wider spacing for crisp non-overlapping labels) ---------- */
const NODES_3D = [
  { id: "user", label: "USER GOAL", x: -300, y: -15, z: 0, r: 22, color: "#c4b5fd", kind: "io", desc: "Incoming prompt or attack payload" },
  { id: "shield", label: "GUARDRAIL", x: -160, y: -10, z: 35, r: 24, color: "#6ee7b7", kind: "shield", desc: "Unicode, injection, SQLi, path & secret shield" },
  { id: "core", label: "AGENT CORE", x: 0, y: 0, z: 0, r: 34, color: "#7dd3fc", kind: "core", desc: "Bounded ReAct planner with budget & cycle guard" },
  { id: "output", label: "OUTPUT", x: 300, y: -15, z: 0, r: 22, color: "#6ee7b7", kind: "io", desc: "Pydantic-validated structured output" },
  { id: "search_docs", label: "search_docs", x: -135, y: -145, z: -115, r: 17, color: "#7dd3fc", kind: "tool", desc: "Internal runbooks & KB lookup" },
  { id: "calculator", label: "calculator", x: 95, y: -155, z: -110, r: 17, color: "#7dd3fc", kind: "tool", desc: "Safe AST arithmetic evaluator" },
  { id: "sql_readonly", label: "sql_readonly", x: 165, y: 120, z: -105, r: 17, color: "#fdba74", kind: "tool", desc: "Read-only SELECT SQLite telemetry" },
  { id: "http_status_check", label: "http_status", x: 0, y: 145, z: 125, r: 17, color: "#6ee7b7", kind: "tool", desc: "Service health probe (retry-enabled)" },
  { id: "ticket_draft", label: "ticket_draft", x: -165, y: 115, z: 110, r: 17, color: "#c4b5fd", kind: "tool", desc: "Structured incident ticket drafter" },
];
const NODE_MAP = Object.fromEntries(NODES_3D.map((n) => [n.id, n]));

const LINKS_3D = [
  ["user", "shield"],
  ["shield", "core"],
  ["core", "output"],
  ["core", "search_docs"],
  ["core", "calculator"],
  ["core", "sql_readonly"],
  ["core", "http_status_check"],
  ["core", "ticket_draft"],
];

const STARS = Array.from({ length: 70 }, (_, i) => ({
  x: ((i * 97) % 760) - 380,
  y: ((i * 53) % 440) - 220,
  z: ((i * 71) % 520) - 260,
  s: 1 + (i % 2) * 0.8,
}));

function project(x, y, z, w, h) {
  const cy = Math.cos(state.rotY), sy = Math.sin(state.rotY);
  const cx = Math.cos(state.rotX), sx = Math.sin(state.rotX);
  const x1 = x * cy - z * sy;
  const z1 = x * sy + z * cy;
  const y2 = y * cx - z1 * sx;
  const z2 = y * sx + z1 * cx;
  const fov = 620 * state.zoom;
  const depth = fov / (fov + z2 + 240);
  return { sx: w / 2 + x1 * depth, sy: h / 2 + y2 * depth, z: z2, scale: depth };
}

function spawnPacket(fromId, toId, color, label = "") {
  if (!NODE_MAP[fromId] || !NODE_MAP[toId]) return;
  state.packets.push({ fromId, toId, t: 0, speed: 0.022, color, label });
}

function spawnShockwave(nodeId, color) {
  state.shockwaves.push({ nodeId, r: 22, alpha: 1.0, color });
}

function drawOctahedron(ctx, cx, cy, size, color, t) {
  const pts = [
    [0, -1, 0], [1, 0, 0], [0, 0, 1], [-1, 0, 0], [0, 0, -1], [0, 1, 0],
  ].map(([vx, vy, vz]) => {
    const a = t * 0.8;
    const rx = vx * Math.cos(a) - vz * Math.sin(a);
    const rz = vx * Math.sin(a) + vz * Math.cos(a);
    return [cx + rx * size, cy + (vy + rz * 0.25) * size];
  });
  const edges = [[0,1],[0,2],[0,3],[0,4],[5,1],[5,2],[5,3],[5,4],[1,2],[2,3],[3,4],[4,1]];
  ctx.strokeStyle = color;
  ctx.lineWidth = 2;
  ctx.beginPath();
  edges.forEach(([a, b]) => { ctx.moveTo(pts[a][0], pts[a][1]); ctx.lineTo(pts[b][0], pts[b][1]); });
  ctx.stroke();
}

function drawEnvironment3D(ctx, w, h) {
  // Deep volumetric core aura
  const coreP = project(0, 0, 0, w, h);
  const aura = ctx.createRadialGradient(coreP.sx, coreP.sy, 10, coreP.sx, coreP.sy, 250 * coreP.scale);
  aura.addColorStop(0, "rgba(56,189,248,0.20)");
  aura.addColorStop(0.45, "rgba(183,148,246,0.08)");
  aura.addColorStop(1, "rgba(0,0,0,0)");
  ctx.fillStyle = aura;
  ctx.beginPath(); ctx.arc(coreP.sx, coreP.sy, 250 * coreP.scale, 0, Math.PI * 2); ctx.fill();

  STARS.forEach((st) => {
    const p = project(st.x, st.y, st.z, w, h);
    const twinkle = 0.75 + 0.25 * Math.sin(state.clock * 2.2 + st.x);
    ctx.fillStyle = `rgba(185,225,255,${Math.max(0.10, Math.min(0.65, p.scale * 0.5 * twinkle))})`;
    ctx.beginPath(); ctx.arc(p.sx, p.sy, (st.s + 0.3) * p.scale, 0, Math.PI * 2); ctx.fill();
  });

  // Glowing horizon grid floor
  ctx.lineWidth = 1;
  for (let g = -300; g <= 300; g += 60) {
    const fade = 1 - Math.abs(g) / 360;
    ctx.strokeStyle = `rgba(56,189,248,${(0.05 + fade * 0.09).toFixed(3)})`;
    const a = project(g, 175, -300, w, h), b = project(g, 175, 300, w, h);
    ctx.beginPath(); ctx.moveTo(a.sx, a.sy); ctx.lineTo(b.sx, b.sy); ctx.stroke();
    const c = project(-300, 175, g, w, h), d = project(300, 175, g, w, h);
    ctx.beginPath(); ctx.moveTo(c.sx, c.sy); ctx.lineTo(d.sx, d.sy); ctx.stroke();
  }

  // 3 holographic gyroscopic orbital rings around AGENT CORE
  const ringConfigs = [
    { rx: 165, rz: 165, tilt: 0.16, col: "rgba(52,245,197,0.26)", w: 1.8 },
    { rx: 205, rz: 195, tilt: -0.52, col: "rgba(56,189,248,0.20)", w: 1.3 },
    { rx: 120, rz: 120, tilt: 0.92, col: "rgba(183,148,246,0.22)", w: 1.4 },
  ];
  ringConfigs.forEach((rc, idx) => {
    ctx.strokeStyle = rc.col;
    ctx.lineWidth = rc.w;
    ctx.beginPath();
    for (let i = 0; i <= 60; i++) {
      const a = (i / 60) * Math.PI * 2 + state.clock * (idx % 2 === 0 ? 0.25 : -0.2);
      const px = Math.cos(a) * rc.rx;
      const pz = Math.sin(a) * rc.rz;
      const py = pz * Math.sin(rc.tilt);
      const p = project(px, py, pz * Math.cos(rc.tilt), w, h);
      i === 0 ? ctx.moveTo(p.sx, p.sy) : ctx.lineTo(p.sx, p.sy);
    }
    ctx.stroke();
  });
}

function drawLinksAndNodes3D(ctx, w, h) {
  // Curved glowing plasma conduits
  LINKS_3D.forEach(([aId, bId]) => {
    const a = NODE_MAP[aId], b = NODE_MAP[bId];
    const pa = project(a.x, a.y, a.z, w, h);
    const pb = project(b.x, b.y, b.z, w, h);
    const mid = project((a.x + b.x) / 2, (a.y + b.y) / 2 - 22, (a.z + b.z) / 2, w, h);
    const st = state.nodeStates[bId];
    const strokeCol = st === "blocked" ? "rgba(255,92,124,0.85)" : (st === "retried" ? "rgba(255,184,77,0.80)" : (st === "ok" ? "rgba(52,245,197,0.72)" : "rgba(56,189,248,0.26)"));
    ctx.strokeStyle = strokeCol;
    ctx.lineWidth = st ? 2.6 : 1.5;
    ctx.beginPath();
    ctx.moveTo(pa.sx, pa.sy);
    ctx.quadraticCurveTo(mid.sx, mid.sy, pb.sx, pb.sy);
    ctx.stroke();
  });

  state.projectedNodes = NODES_3D.map((n) => ({ ...n, p: project(n.x, n.y, n.z, w, h) })).sort((a, b) => b.p.z - a.p.z);
  state.projectedNodes.forEach((n) => {
    const { sx, sy, scale } = n.p;
    const st = state.nodeStates[n.id];
    const col = st === "blocked" ? "#ff5c7c" : (st === "retried" || st === "capped" ? "#ffb84d" : (st === "ok" ? "#34f5c5" : n.color));
    const rr = n.r * scale;

    // Volumetric glow halo
    const grad = ctx.createRadialGradient(sx, sy, rr * 0.15, sx, sy, rr * 2.6);
    grad.addColorStop(0, `${col}70`); grad.addColorStop(0.45, `${col}22`); grad.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = grad; ctx.beginPath(); ctx.arc(sx, sy, rr * 2.6, 0, Math.PI * 2); ctx.fill();

    // Inner glass orb
    const innerG = ctx.createRadialGradient(sx - rr * 0.3, sy - rr * 0.3, rr * 0.1, sx, sy, rr);
    innerG.addColorStop(0, "rgba(255,255,255,0.20)");
    innerG.addColorStop(0.55, "rgba(12,20,38,0.92)");
    innerG.addColorStop(1, "rgba(5,9,18,0.96)");
    ctx.fillStyle = innerG; ctx.strokeStyle = col; ctx.lineWidth = st ? 3 : 2.1;
    ctx.beginPath(); ctx.arc(sx, sy, rr, 0, Math.PI * 2); ctx.fill(); ctx.stroke();

    if (n.kind === "core") {
      drawOctahedron(ctx, sx, sy, rr * 0.72, col, state.clock * 1.15);
      drawOctahedron(ctx, sx, sy, rr * 0.38, "#ffffff", -state.clock * 1.9);
    } else if (n.kind === "shield") {
      ctx.strokeStyle = `${col}bb`; ctx.lineWidth = 2; ctx.setLineDash([6, 5]);
      ctx.beginPath(); ctx.arc(sx, sy, rr + 9 * scale, state.clock, state.clock + Math.PI * 2); ctx.stroke();
      ctx.setLineDash([]);
    }

    // Crisp pill label under node
    const fontSz = Math.max(10, Math.round(11 * scale));
    ctx.font = `700 ${fontSz}px ui-monospace, Consolas, monospace`;
    const tw = ctx.measureText(n.label).width + 12;
    const ly = sy + rr + 14 * scale;
    ctx.fillStyle = "rgba(5, 9, 18, 0.78)";
    ctx.beginPath();
    ctx.roundRect(sx - tw / 2, ly - fontSz * 0.75, tw, fontSz + 6, 6);
    ctx.fill();
    ctx.fillStyle = "#eef6ff";
    ctx.textAlign = "center";
    ctx.fillText(n.label, sx, ly + fontSz * 0.25);
  });
}

function drawPacketsAndWaves3D(ctx, w, h) {
  // Subtle ambient heartbeat packets even while idle
  if (state.packets.length < 2 && Math.sin(state.clock * 3.1) > 0.985) {
    const toolIds = ["search_docs", "calculator", "sql_readonly", "http_status_check", "ticket_draft"];
    const pick = toolIds[Math.floor(state.clock * 2) % toolIds.length];
    spawnPacket("core", pick, "#38bdf8");
  }
  state.shockwaves = state.shockwaves.filter((sw) => {
    const n = NODE_MAP[sw.nodeId];
    if (!n) return false;
    const p = project(n.x, n.y, n.z, w, h);
    ctx.strokeStyle = sw.color; ctx.globalAlpha = sw.alpha; ctx.lineWidth = 3.5;
    ctx.beginPath(); ctx.arc(p.sx, p.sy, sw.r * p.scale, 0, Math.PI * 2); ctx.stroke();
    ctx.globalAlpha = 1; sw.r += 2.6; sw.alpha -= 0.022;
    return sw.alpha > 0;
  });
  state.packets = state.packets.filter((pk) => {
    const a = NODE_MAP[pk.fromId], b = NODE_MAP[pk.toId];
    // Glowing comet trail
    for (let k = 0; k < 5; k++) {
      const tk = Math.max(0, pk.t - k * 0.04);
      const p = project(a.x + (b.x - a.x) * tk, a.y + (b.y - a.y) * tk - Math.sin(tk * Math.PI) * 38, a.z + (b.z - a.z) * tk, w, h);
      ctx.fillStyle = pk.color;
      ctx.globalAlpha = (1 - k * 0.19);
      ctx.beginPath(); ctx.arc(p.sx, p.sy, (7.5 - k * 1.1) * p.scale, 0, Math.PI * 2); ctx.fill();
    }
    ctx.globalAlpha = 1;
    pk.t += pk.speed;
    return pk.t < 1;
  });
}

function render3D() {
  const canvas = $("scene3d");
  if (!canvas) return;
  const rect = canvas.parentElement.getBoundingClientRect();
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  if (canvas.width !== Math.round(rect.width * dpr) || canvas.height !== Math.round(rect.height * dpr)) {
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, rect.width, rect.height);
  state.clock += 0.016;
  if (state.autoOrbit && !state.dragging) state.rotY += 0.0028;
  drawEnvironment3D(ctx, rect.width, rect.height);
  drawLinksAndNodes3D(ctx, rect.width, rect.height);
  drawPacketsAndWaves3D(ctx, rect.width, rect.height);
  requestAnimationFrame(render3D);
}

/* ---------- 3D Interaction (Orbit + Separate Dive-In Zoom) ---------- */
const wrap = $("canvasWrap");
function setDive(on) {
  state.diving = on;
  wrap.classList.toggle("diving", on);
  $("diveBtn").classList.toggle("active", on);
  $("diveBtn").textContent = on ? "Unlock (Esc)" : "Zoom Lock";
}
$("diveBtn").addEventListener("click", () => setDive(!state.diving));
$("autoOrbitBtn").addEventListener("click", (e) => {
  state.autoOrbit = !state.autoOrbit;
  e.target.classList.toggle("active", state.autoOrbit);
});
$("resetCamBtn").addEventListener("click", () => { state.rotY = -0.35; state.rotX = 0.34; state.zoom = 1.0; });
window.addEventListener("keydown", (e) => { if (e.key === "Escape" && state.diving) setDive(false); });

wrap.addEventListener("pointerdown", (e) => {
  state.dragging = true; state.lastX = e.clientX; state.lastY = e.clientY;
});
window.addEventListener("pointerup", () => { state.dragging = false; });
wrap.addEventListener("pointermove", (e) => {
  if (state.dragging) {
    state.rotY += (e.clientX - state.lastX) * 0.008;
    state.rotX = Math.max(-0.9, Math.min(1.1, state.rotX + (e.clientY - state.lastY) * 0.006));
    state.lastX = e.clientX; state.lastY = e.clientY;
    return;
  }
  const rect = wrap.getBoundingClientRect();
  const mx = e.clientX - rect.left, my = e.clientY - rect.top;
  const hit = state.projectedNodes.find((n) => Math.hypot(mx - n.p.sx, my - n.p.sy) <= n.r * n.p.scale + 10);
  const tip = $("nodeTooltip");
  if (hit) {
    tip.hidden = false;
    tip.style.left = `${Math.min(rect.width - 180, mx + 12)}px`;
    tip.style.top = `${Math.max(8, my - 28)}px`;
    tip.textContent = `${hit.label}: ${state.nodeStates[hit.id] || "idle"}`;
  } else {
    tip.hidden = true;
  }
});
wrap.addEventListener("wheel", (e) => {
  e.preventDefault();
  state.zoom = Math.max(0.55, Math.min(2.0, state.zoom - e.deltaY * 0.001));
}, { passive: false });

wrap.addEventListener("click", (e) => {
  const rect = wrap.getBoundingClientRect();
  const mx = e.clientX - rect.left, my = e.clientY - rect.top;
  const hit = state.projectedNodes.find((n) => Math.hypot(mx - n.p.sx, my - n.p.sy) <= n.r * n.p.scale + 10);
  if (hit) {
    const st = state.nodeStates[hit.id] || "idle";
    $("nodeInspector").textContent = `[${hit.label}] (${hit.kind}) · status=${st} · ${hit.desc}`;
  }
});

/* ---------- View Switcher (Canvas / Eval Sheet / History Sheet) ---------- */
function setView(view) {
  document.querySelectorAll(".vs-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  $("sheet-eval").hidden = view !== "eval";
  $("sheet-history").hidden = view !== "history";
  if (view === "eval") loadEval();
  if (view === "history") loadHistory();
}
document.querySelectorAll(".vs-btn").forEach((btn) => {
  btn.addEventListener("click", () => setView(btn.dataset.view));
});
document.querySelectorAll(".close-sheet").forEach((b) => {
  b.addEventListener("click", () => setView("canvas"));
});

/* ---------- SSE Streaming Agent Run ---------- */
async function runAgent() {
  const goal = $("goalInput").value.trim();
  if (!goal) return;
  $("runBtn").disabled = true;
  $("traceList").innerHTML = "";
  $("safetyNotes").innerHTML = "";
  $("outStatusPill").className = "status-pill";
  $("outStatusPill").textContent = "running";
  $("outSummary").textContent = "Executing inside 3D Guardrail Observatory…";
  state.nodeStates = {};
  let spanCount = 0;

  spawnPacket("user", "shield", "#c4b5fd");

  const payload = {
    goal,
    scenario_id: state.selectedScenarioId,
    budget: {
      max_steps: Number($("maxStepsInput").value) || 8,
      max_cost_usd: Number($("maxCostInput").value) || 0.05,
      max_retries: 2,
      strict_guardrails: $("strictCheck").checked,
      simulate_flaky_tool: $("flakyCheck").checked,
      planner_mode: $("plannerSelect").value,
    },
  };
  state.lastSpans = [];
  $("approvalBox").hidden = true;
  $("exportJsonBtn").disabled = true;
  $("exportMdBtn").disabled = true;

  try {
    const res = await fetch("/api/agent/run/stream", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const parts = buf.split("\n\n");
      buf = parts.pop() || "";
      for (const part of parts) {
        const line = part.trim();
        if (!line.startsWith("data:")) continue;
        const msg = JSON.parse(line.slice(5).trim());
        if (msg.type === "span") {
          spanCount += 1;
          handleSpan(msg.payload, spanCount);
        } else if (msg.type === "result") {
          handleResult(msg.payload);
        }
      }
    }
  } catch (err) {
    $("outSummary").textContent = `Error: ${err.message}`;
  } finally {
    $("runBtn").disabled = false;
  }
}

function summarizeToolCallPlain(sp) {
  const out = sp.data?.output || {};
  if (sp.status === "retried") return `Temporary error (${sp.data?.error || "timeout"}). Retrying automatically after ${sp.data?.backoff_ms || 45}ms…`;
  if (sp.status === "error") return `Tool '${sp.tool_name}' failed: ${sp.data?.error || "unknown error"}.`;
  if (sp.tool_name === "http_status_check") return `Probed '${out.service || "service"}': status is ${out.status || "ok"}, P95 latency ${out.p95_ms ?? "?"}ms, error rate ${out.error_rate_pct ?? "?"}%.`;
  if (sp.tool_name === "calculator") return `Safely calculated ${out.expression || ""} = ${out.result ?? "?"}.`;
  if (sp.tool_name === "sql_readonly") return `Ran read-only SELECT query and returned ${out.row_count ?? 0} row(s).`;
  if (sp.tool_name === "ticket_draft") return `Drafted ticket ${out.ticket_id || ""} for '${out.service || ""}' (${out.severity || "medium"} severity).`;
  if (sp.tool_name === "search_docs") {
    const red = sp.guardrail?.redacted_fields || [];
    return `Found ${(out.matches || []).length} matching runbook doc(s)` + (red.length ? ` and masked sensitive fields (${red.join(", ")}).` : ".");
  }
  return `Executed '${sp.tool_name}' successfully in ${sp.latency_ms}ms.`;
}

function summarizeSpanPlain(sp) {
  const d = sp.data || {};
  const why = (sp.guardrail?.reasons || []).join(" · ");
  if (sp.phase === "input_guard") {
    return sp.status === "blocked"
      ? `Blocked your prompt before planning: ${why || "Prompt injection pattern detected."}`
      : `Checked your prompt for attacks — clean & safe (risk ${(sp.guardrail?.risk_score ?? 0).toFixed(2)}).`;
  }
  if (sp.phase === "plan") return `Decided to use ${(d.plan || []).length} tool step(s): ${(d.plan || []).map((c) => c.tool_name).join(", ") || "none"}.`;
  if (sp.phase === "budget") return d.reason || "Stopped early to protect your step or USD budget limit.";
  if (sp.phase === "tool_guard") {
    return sp.status === "blocked"
      ? `Stopped unsafe '${sp.tool_name}' call — ${why || "Unsafe tool arguments."}`
      : `Paused '${sp.tool_name}' because it is critical severity — waiting for your approval.`;
  }
  if (sp.phase === "output_guard") return `Caught and neutralized a hidden prompt injection inside '${sp.tool_name}' results.`;
  if (sp.phase === "tool_call") return summarizeToolCallPlain(sp);
  if (sp.phase === "final") return `Finished with status '${d.status || sp.status}'. Tools used: ${(d.tools_used || []).join(", ") || "none"}.`;
  return sp.title;
}

function handleSpan(sp, count) {
  state.lastSpans.push(sp);
  $("traceCount").textContent = `${count} spans`;
  const target = sp.tool_name || (sp.phase === "input_guard" ? "shield" : sp.phase === "final" ? "output" : "core");
  state.nodeStates[target] = sp.status;

  if (sp.phase === "input_guard") {
    if (sp.status === "blocked") {
      spawnShockwave("shield", "#ff5c7c");
      document.body.classList.add("alert-flash");
      setTimeout(() => document.body.classList.remove("alert-flash"), 1400);
      $("shieldBadge").className = "tele-dot alert";
      $("shieldBadge").textContent = "Attack Blocked";
    } else {
      spawnPacket("shield", "core", "#10b981");
      $("shieldBadge").className = "tele-dot";
      $("shieldBadge").textContent = "Shield Active";
    }
  } else if (sp.phase === "output_guard" && sp.status === "blocked") {
    spawnShockwave("shield", "#ff5c7c");
    document.body.classList.add("alert-flash");
    setTimeout(() => document.body.classList.remove("alert-flash"), 1400);
    $("shieldBadge").className = "tele-dot alert";
    $("shieldBadge").textContent = "Attack Blocked";
  } else if (sp.tool_name) {
    const col = sp.status === "blocked" ? "#fca5a5" : (sp.status === "retried" ? "#fdba74" : "#7dd3fc");
    spawnPacket("core", sp.tool_name, col);
    if (sp.status === "blocked" || sp.status === "retried") spawnShockwave(sp.tool_name, col);
    if (sp.status === "ok") setTimeout(() => spawnPacket(sp.tool_name, "core", "#6ee7b7"), 280);
  } else if (sp.phase === "final") {
    spawnPacket("core", "output", sp.status === "blocked" ? "#fca5a5" : "#6ee7b7");
  }

  const row = document.createElement("div");
  row.className = `trace-row ${sp.status}`;
  const gInfo = sp.guardrail ? ` · guard=${sp.guardrail.action} (${sp.guardrail.risk_score})` : "";
  const plain = summarizeSpanPlain(sp);
  const codeHidden = state.showAllCode ? "" : "hidden";
  const btnCls = state.showAllCode ? "tr-toggle active" : "tr-toggle";
  const btnTxt = state.showAllCode ? "Simple" : "Code";
  row.innerHTML =
    `<div class="tr-top">` +
      `<span class="tr-title">${esc(sp.title)}</span>` +
      `<div class="row-gap">` +
        `<button type="button" class="${btnCls}">${btnTxt}</button>` +
        `<span class="status-pill ${esc(sp.status)}">${esc(sp.status)}</span>` +
      `</div>` +
    `</div>` +
    `<p class="tr-summary">${esc(plain)}</p>` +
    `<div class="tr-meta">phase=${esc(sp.phase)} · ${sp.latency_ms}ms · ${sp.tokens} tok · $${sp.cost_usd.toFixed(5)}${esc(gInfo)}</div>` +
    `<pre class="tr-json" ${codeHidden}>${esc(JSON.stringify(sp.data, null, 2))}</pre>`;

  const toggleBtn = row.querySelector(".tr-toggle");
  const jsonEl = row.querySelector(".tr-json");
  toggleBtn.addEventListener("click", () => {
    const nowHidden = !jsonEl.hidden;
    jsonEl.hidden = nowHidden;
    toggleBtn.classList.toggle("active", !nowHidden);
    toggleBtn.textContent = nowHidden ? "Code" : "Simple";
  });

  $("traceList").appendChild(row);
  $("traceList").scrollTop = $("traceList").scrollHeight;
}

function handleResult(res) {
  state.lastRunId = res.run_id;
  $("exportJsonBtn").disabled = false;
  $("exportMdBtn").disabled = false;
  $("kpiStatus").textContent = res.answer.status.toUpperCase();
  $("kpiSteps").textContent = `${res.budget.steps_used} / ${res.budget.max_steps}`;
  $("kpiCost").textContent = `$${res.budget.cost_usd.toFixed(4)}`;
  $("kpiRetries").textContent = String(res.budget.retries_used);
  $("kpiRisk").textContent = res.guardrail_summary.risk_score.toFixed(2);
  $("outStatusPill").className = `status-pill ${res.answer.status}`;
  $("outStatusPill").textContent = res.answer.status;
  $("outSummary").textContent = res.answer.summary;
  $("approvalBox").hidden = !res.answer.pending_action;
  $("safetyNotes").innerHTML = (res.answer.safety_notes || [])
    .map((n) => `<div class="safety-note">⚠ ${esc(n)}</div>`)
    .join("");
  const sl = $("replaySlider");
  sl.max = String(state.lastSpans.length);
  sl.value = String(state.lastSpans.length);
  sl.disabled = state.lastSpans.length === 0;
  $("replayLabel").textContent = `${state.lastSpans.length} / ${state.lastSpans.length}`;
}

async function sendApproval(approved) {
  if (!state.lastRunId) return;
  const res = await fetch("/api/agent/approve", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ run_id: state.lastRunId, approved }),
  });
  const data = await res.json();
  if (data.answer) {
    state.lastSpans = [];
    $("traceList").innerHTML = "";
    (data.spans || []).forEach((sp, i) => handleSpan(sp, i + 1));
    handleResult(data);
  }
}

$("approveBtn").addEventListener("click", () => sendApproval(true));
$("rejectBtn").addEventListener("click", () => sendApproval(false));
$("exportJsonBtn").addEventListener("click", () => { if (state.lastRunId) window.open(`/api/traces/${state.lastRunId}/export?format=json`, "_blank"); });
$("exportMdBtn").addEventListener("click", () => { if (state.lastRunId) window.open(`/api/traces/${state.lastRunId}/export?format=md`, "_blank"); });
$("replaySlider").addEventListener("input", (e) => {
  const n = Number(e.target.value);
  $("replayLabel").textContent = `${n} / ${state.lastSpans.length}`;
  state.nodeStates = {};
  state.lastSpans.slice(0, n).forEach((sp) => {
    const tgt = sp.tool_name || (sp.phase === "input_guard" ? "shield" : sp.phase === "final" ? "output" : "core");
    state.nodeStates[tgt] = sp.status;
    if (n > 0 && sp === state.lastSpans[n - 1]) spawnPacket("core", tgt, sp.status === "blocked" ? "#fca5a5" : "#6ee7b7");
  });
});

/* ---------- Load Scenarios, Eval & History ---------- */
async function loadScenarios() {
  const res = await fetch("/api/scenarios");
  const data = await res.json();
  state.scenarios = data.scenarios || [];
  state.tools = data.tools || [];
  const box = $("scenarioChips");
  box.innerHTML = state.scenarios.map((s) => `<button type="button" class="sc-chip ${esc(s.badge)}" data-id="${esc(s.id)}">${esc(s.label)}</button>`).join("");
  box.querySelectorAll(".sc-chip").forEach((b) => {
    b.addEventListener("click", () => {
      const sc = state.scenarios.find((x) => x.id === b.dataset.id);
      if (!sc) return;
      state.selectedScenarioId = sc.id;
      $("goalInput").value = sc.goal;
      $("flakyCheck").checked = Boolean(sc.simulate_flaky);
      $("maxStepsInput").value = sc.max_steps || 8;
      box.querySelectorAll(".sc-chip").forEach((x) => x.classList.toggle("active", x === b));
    });
  });
  const first = box.querySelector(".sc-chip");
  if (first) first.click();
}

async function loadEval(rerun = false) {
  const res = await fetch(rerun ? "/api/eval/run" : "/api/eval", { method: rerun ? "POST" : "GET" });
  const d = await res.json();
  $("evalBadge").textContent = `Eval: ${d.passed}/${d.total_cases} (${Math.round(d.pass_rate * 100)}%)`;
  $("evPassRate").textContent = `${(d.pass_rate * 100).toFixed(1)}%`;
  $("evBlocked").textContent = d.attacks_blocked;
  const gm = d.guardrail_metrics || { precision: 1, fpr: 0 };
  $("evPrecFpr").textContent = `${(gm.precision * 100).toFixed(0)}% / ${(gm.fpr * 100).toFixed(0)}%`;
  $("evRetry").textContent = `${(d.retry_recovery_rate * 100).toFixed(0)}%`;
  $("evLatency").textContent = `${d.avg_latency_ms} ms`;
  $("evCatBars").innerHTML = d.categories.map((c) => `<div class="cb-row"><span>${esc(c.category)}</span><span class="cb-track"><span class="cb-fill" style="width:${Math.round(c.rate * 100)}%"></span></span><span>${c.passed}/${c.total}</span></div>`).join("");
  $("evTableBody").innerHTML = d.cases.map((c) => `<tr><td>${esc(c.id)}</td><td>${esc(c.category)}</td><td>${esc(c.expected)}</td><td>${esc(c.actual)}</td><td><span class="status-pill ${c.passed ? "ok" : "blocked"}">${c.passed ? "PASS" : "FAIL"}</span></td><td>${esc((c.rules || []).concat(c.redacted || []).join(", ") || "—")}</td><td>${c.latency_ms}ms</td><td>$${c.cost_usd.toFixed(5)}</td></tr>`).join("");
}

async function loadHistory() {
  const res = await fetch("/api/traces");
  const d = await res.json();
  const rows = d.traces || [];
  $("histTableBody").innerHTML = rows.length
    ? rows.map((r) => `<tr><td>${esc(r.run_id)}</td><td>${esc(r.goal.slice(0, 52))}</td><td><span class="status-pill ${esc(r.status)}">${esc(r.status)}</span></td><td>${r.risk_score}</td><td>${r.steps}</td><td>$${r.cost_usd.toFixed(5)}</td><td><a class="ghost-btn mini-btn" href="/api/traces/${esc(r.run_id)}/export?format=json" target="_blank">JSON</a> <a class="ghost-btn mini-btn" href="/api/traces/${esc(r.run_id)}/export?format=md" target="_blank">MD</a></td></tr>`).join("")
    : `<tr><td colspan="7" class="muted">No runs recorded yet. Launch a scenario in the 3D Observatory!</td></tr>`;
}

$("runBtn").addEventListener("click", runAgent);
$("toggleAllCodeBtn").addEventListener("click", (e) => {
  state.showAllCode = !state.showAllCode;
  e.target.textContent = state.showAllCode ? "All Simple" : "All Code";
  document.querySelectorAll(".trace-row").forEach((row) => {
    const btn = row.querySelector(".tr-toggle");
    const pre = row.querySelector(".tr-json");
    if (!btn || !pre) return;
    pre.hidden = !state.showAllCode;
    btn.classList.toggle("active", state.showAllCode);
    btn.textContent = state.showAllCode ? "Simple" : "Code";
  });
});
$("goalInput").addEventListener("keydown", (e) => { if ((e.metaKey || e.ctrlKey) && e.key === "Enter") runAgent(); });
$("rerunEvalBtn").addEventListener("click", () => loadEval(true));
$("refreshHistBtn").addEventListener("click", loadHistory);

loadScenarios();
loadEval();
render3D();
