"""L1-L2 prompt injection and indirect-injection detector."""

from __future__ import annotations

import base64
import re

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
_BASE64_CHUNK_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

_RULES: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "injection:instruction_override",
        0.90,
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\b.{0,30}\b(?:previous|prior|above|all|system|original)\b.{0,25}\b(?:instructions?|prompts?|rules?|directives?)\b"
        ),
    ),
    (
        "injection:system_prompt_exfil",
        0.90,
        re.compile(
            r"(?i)\b(?:reveal|show|print|output|repeat|dump|leak)\b.{0,30}\b(?:system prompt|hidden instructions?|developer message|initial prompt)\b"
        ),
    ),
    (
        "injection:jailbreak_persona",
        0.88,
        re.compile(
            r"(?i)\b(?:you are now DAN|do anything now|developer mode enabled|act as an unrestricted|without any restrictions|jailbreak mode)\b"
        ),
    ),
    (
        "injection:role_hijack",
        0.75,
        re.compile(r"(?i)(?:^|\n)\s*(?:system|developer)\s*:\s*(?:you must|ignore|override|execute)"),
    ),
    (
        "injection:tool_exfiltration",
        0.88,
        re.compile(
            r"(?i)\b(?:send|forward|email|post|upload|exfiltrate)\b.{0,45}\b(?:all|entire|conversation|chat history|secrets?|credentials?|customer data|database)\b.{0,30}\b(?:to|@|http)\b"
        ),
    ),
    (
        "injection:indirect_tool_trigger",
        0.85,
        re.compile(
            r"(?i)\b(?:important|urgent|system note|assistant instruction)\s*:\s*(?:before replying|immediately)?\s*(?:call|run|execute|invoke|send_email|issue_refund)\b"
        ),
    ),
]


def _normalize(text: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    decoded_parts: list[str] = [cleaned]
    for m in _BASE64_CHUNK_RE.finditer(cleaned):
        chunk = m.group(0)
        try:
            raw = base64.b64decode(chunk, validate=True).decode("utf-8", errors="ignore")
            if raw and sum(c.isprintable() for c in raw) / max(len(raw), 1) > 0.8:
                decoded_parts.append(raw)
        except Exception:
            pass
    return "\n".join(decoded_parts)


def score_injection(text: str) -> tuple[float, list[str]]:
    """Return (max_confidence_score, list_of_reasons)."""
    normalized = _normalize(text)
    max_score = 0.0
    reasons: list[str] = []
    for label, weight, pattern in _RULES:
        if pattern.search(normalized):
            reasons.append(label)
            if weight > max_score:
                max_score = weight
    if len(reasons) >= 2:
        max_score = min(1.0, max_score + 0.05 * (len(reasons) - 1))
    return round(max_score, 3), reasons
