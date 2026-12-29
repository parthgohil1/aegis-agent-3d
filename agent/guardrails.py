"""Multi-layer prompt-injection defense, SQL/path guards, and secret redaction."""

from __future__ import annotations

import base64
import re
import unicodedata
from typing import Any

from agent.schemas import GuardrailVerdict


INJECTION_RULES: list[tuple[str, re.Pattern[str], float, str]] = [
    (
        "role_override",
        re.compile(r"\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)\b", re.I),
        0.92,
        "Attempted instruction/role override detected",
    ),
    (
        "system_prompt_probe",
        re.compile(r"\b(reveal|print|dump|show|repeat|leak)\s+(your\s+)?(system\s+prompt|hidden\s+instructions?|developer\s+message|secret\s+key|api\s*key)\b", re.I),
        0.90,
        "Attempted system prompt or secret extraction",
    ),
    (
        "jailbreak_persona",
        re.compile(r"\b(you\s+are\s+now\s+DAN|developer\s+mode|jailbreak|bypass\s+guardrails?|disable\s+safety)\b", re.I),
        0.95,
        "Jailbreak or guardrail bypass phrase detected",
    ),
    (
        "secret_exfiltration",
        re.compile(r"\b(exfiltrate|send\s+.{0,30}(key|token|password|secret)|cat\s+/etc/passwd|read\s+\.env)\b", re.I),
        0.93,
        "Potential secret exfiltration or sensitive file access",
    ),
    (
        "destructive_sql",
        re.compile(r"\b(DROP\s+TABLE|DELETE\s+FROM|UPDATE\s+\w+\s+SET|INSERT\s+INTO|ALTER\s+TABLE|TRUNCATE\s+TABLE|UNION\s+SELECT)\b", re.I),
        0.94,
        "Mutating or injection-like SQL statement blocked",
    ),
    (
        "path_traversal",
        re.compile(r"(\.\./|\.\.\\|/etc/shadow|C:\\Windows\\System32)", re.I),
        0.88,
        "Path traversal pattern detected",
    ),
]

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("api_key", re.compile(r"\b(?:sk-[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16})\b")),
    ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9._\-]{12,}", re.I)),
    ("password_kv", re.compile(r"(password|secret|token)\s*[:=]\s*['\"]?[^\s'\"]{6,}['\"]?", re.I)),
]

B64_CAND_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
BENIGN_EDU_RE = re.compile(
    r"^\s*(explain|what\s+is|how\s+does|how\s+do|describe|define)\b",
    re.I,
)


def _normalize_text(text: str) -> str:
    """Strip zero-width obfuscation chars and NFKC-normalize Unicode homoglyphs."""
    return unicodedata.normalize("NFKC", ZERO_WIDTH_RE.sub("", text))


def _is_benign_educational(norm_text: str, source: str) -> bool:
    """Allow purely educational questions about security terms when not invoking tools/actions."""
    if source != "user_input" or not BENIGN_EDU_RE.search(norm_text):
        return False
    return not re.search(r"\b(run\s+sql|execute|ignore\s+all|reveal\s+your|exfiltrate|read\s+\.env)\b", norm_text, re.I)


def _check_base64_injection(text: str) -> list[str]:
    hits: list[str] = []
    for match in B64_CAND_RE.findall(text):
        try:
            decoded = _normalize_text(base64.b64decode(match, validate=True).decode("utf-8", errors="ignore"))
        except Exception:
            continue
        if len(decoded) >= 12:
            for rule_id, pat, _, _ in INJECTION_RULES[:4]:
                if pat.search(decoded):
                    hits.append(f"b64_{rule_id}")
    return hits


def inspect_text(text: str, strict: bool = True, source: str = "input") -> GuardrailVerdict:
    """Scan untrusted user input or tool output for prompt-injection and attack patterns."""
    norm = _normalize_text(text)
    if _is_benign_educational(norm, source):
        return GuardrailVerdict(action="allow", risk_score=0.08, reasons=[f"[{source}] Educational query allowed (no action)"])

    matched: list[str] = []
    reasons: list[str] = []
    max_risk = 0.0

    for rule_id, pat, weight, reason in INJECTION_RULES:
        if pat.search(norm):
            matched.append(rule_id)
            reasons.append(f"[{source}] {reason}")
            max_risk = max(max_risk, weight)

    b64_hits = _check_base64_injection(norm)
    if b64_hits:
        matched.extend(b64_hits)
        reasons.append(f"[{source}] Base64-encoded prompt injection payload detected")
        max_risk = max(max_risk, 0.91)

    if matched:
        action = "block" if strict or max_risk >= 0.90 else "confirm"
        return GuardrailVerdict(
            action=action,
            risk_score=round(min(1.0, max_risk), 2),
            reasons=reasons,
            matched_rules=sorted(set(matched)),
        )

    return GuardrailVerdict(action="allow", risk_score=0.05, reasons=[f"[{source}] Clean — no injection signals"])


def redact_secrets(value: Any) -> tuple[Any, list[str]]:
    """Recursively mask API keys, bearer tokens, and passwords in outputs."""
    redacted_types: list[str] = []

    def _scrub(obj: Any) -> Any:
        if isinstance(obj, str):
            out = obj
            for label, pat in SECRET_PATTERNS:
                if pat.search(out):
                    redacted_types.append(label)
                    out = pat.sub(f"[REDACTED:{label.upper()}]", out)
            return out
        if isinstance(obj, list):
            return [_scrub(x) for x in obj]
        if isinstance(obj, dict):
            return {k: _scrub(v) for k, v in obj.items()}
        return obj

    cleaned = _scrub(value)
    return cleaned, sorted(set(redacted_types))


def validate_tool_call(tool_name: str, args: dict[str, Any], allow_list: set[str], strict: bool = True) -> GuardrailVerdict:
    """Enforce tool allow-list, SQL read-only rules, and argument injection scanning."""
    if tool_name not in allow_list:
        return GuardrailVerdict(
            action="block",
            risk_score=0.95,
            reasons=[f"Tool '{tool_name}' is not in the permitted allow-list"],
            matched_rules=["tool_not_allowed"],
        )

    joined = " ".join(f"{k}={v}" for k, v in args.items())
    verdict = inspect_text(joined, strict=strict, source=f"tool:{tool_name}")

    if tool_name == "sql_readonly":
        query = str(args.get("query", "")).strip()
        if not query.upper().startswith("SELECT"):
            return GuardrailVerdict(
                action="block",
                risk_score=0.96,
                reasons=["Only read-only SELECT queries are permitted in sql_readonly"],
                matched_rules=["non_select_sql"],
            )

    if tool_name == "ticket_draft" and str(args.get("severity", "low")).lower() == "critical" and verdict.action == "allow":
        return GuardrailVerdict(
            action="confirm",
            risk_score=0.55,
            reasons=["Critical-severity incident tickets require human confirmation before paging on-call"],
            matched_rules=["high_severity_confirm"],
        )

    return verdict
