"""PII detection and redaction with first-class Indian entity recognizers."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Verhoeff tables for Aadhaar checksum validation
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff_valid(number: str) -> bool:
    digits = re.sub(r"\D", "", number)
    if len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    c = 0
    for i, item in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(item)]]
    return c == 0


def luhn_valid(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


@dataclass(frozen=True)
class PiiMatch:
    entity_type: str
    start: int
    end: int
    value: str


_PATTERNS: dict[str, re.Pattern[str]] = {
    "IN_AADHAAR": re.compile(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b"),
    "IN_PAN": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    "IN_GSTIN": re.compile(r"\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"),
    "UPI_ID": re.compile(
        r"\b[a-zA-Z0-9._-]{2,128}@(?:okicici|okhdfcbank|okaxis|oksbi|ybl|ibl|axl|paytm|upi|apl|fbl|icici|sbi|hdfcbank|airtel|jio|kotak|pingpay|waaxis|wahdfcbank|wasbi|waicici)\b",
        re.IGNORECASE,
    ),
    "PHONE_NUMBER": re.compile(r"(?<!\w)(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}\b"),
    "EMAIL_ADDRESS": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "CREDIT_CARD": re.compile(r"\b(?:\d[\s-]?){13,19}\b"),
}


def detect_pii(text: str, entities: list[str] | None = None) -> list[PiiMatch]:
    target_entities = entities or list(_PATTERNS.keys())
    matches: list[PiiMatch] = []
    # Check UPI_ID before EMAIL_ADDRESS so @okicici etc. are classified as UPI_ID
    ordered = [e for e in ["IN_GSTIN", "IN_AADHAAR", "IN_PAN", "UPI_ID", "CREDIT_CARD", "PHONE_NUMBER", "EMAIL_ADDRESS"] if e in target_entities]
    for e in target_entities:
        if e not in ordered and e in _PATTERNS:
            ordered.append(e)

    occupied: list[tuple[int, int]] = []
    for entity in ordered:
        pat = _PATTERNS.get(entity)
        if not pat:
            continue
        for m in pat.finditer(text):
            val = m.group(0)
            if entity == "IN_AADHAAR" and not verhoeff_valid(val):
                continue
            if entity == "CREDIT_CARD" and not luhn_valid(val):
                continue
            s, e = m.start(), m.end()
            if any(not (e <= os or s >= oe) for os, oe in occupied):
                continue
            occupied.append((s, e))
            matches.append(PiiMatch(entity_type=entity, start=s, end=e, value=val))
    matches.sort(key=lambda x: x.start)
    return matches


def redact_pii(text: str, entities: list[str] | None = None) -> tuple[str, list[str]]:
    matches = detect_pii(text, entities)
    if not matches:
        return text, []
    parts: list[str] = []
    cursor = 0
    found_types: list[str] = []
    for m in matches:
        parts.append(text[cursor : m.start])
        parts.append(f"[{m.entity_type}]")
        cursor = m.end
        if m.entity_type not in found_types:
            found_types.append(m.entity_type)
    parts.append(text[cursor:])
    return "".join(parts), found_types
