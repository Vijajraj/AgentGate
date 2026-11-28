"""Secret and credential leakage detector."""

from __future__ import annotations

import re

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("secret:aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("secret:github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("secret:api_key_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("secret:private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("secret:bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{20,}\b", re.IGNORECASE)),
    ("secret:inline_credential", re.compile(r"(?i)\b(?:api_key|secret_key|password|passwd|auth_token)\s*[:=]\s*['\"]?[A-Za-z0-9_.-]{8,}['\"]?")),
]


def detect_secrets(text: str) -> list[str]:
    reasons: list[str] = []
    for label, pat in _SECRET_PATTERNS:
        if pat.search(text):
            reasons.append(label)
    return reasons
