"""Unified Content Guard orchestrating input, output, and tool-result scans."""

from __future__ import annotations

import time
import uuid
from typing import Any

from agentgate.detectors.injection import score_injection
from agentgate.detectors.pii import redact_pii
from agentgate.detectors.secrets import detect_secrets
from agentgate.policies.schema import PolicyDocument


class ContentGuard:
    """Stateless content scanner honoring PolicyDocument rules."""

    def scan_input(self, text: str, policy: PolicyDocument) -> dict[str, Any]:
        t0 = time.perf_counter()
        scan_id = f"scn_{uuid.uuid4().hex[:12]}"
        reasons: list[str] = []
        verdict = "allow"
        redacted = text

        max_len = policy.content.input.max_length
        if len(text) > max_len:
            reasons.append(f"input:exceeds_max_length({len(text)}>{max_len})")
            verdict = "block"

        score, inj_reasons = score_injection(text)
        if score >= policy.content.input.injection.threshold:
            reasons.extend(inj_reasons)
            action = policy.content.input.injection.action
            if action == "block":
                verdict = "block"
            elif action == "flag" and verdict == "allow":
                verdict = "flag"

        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "scan_id": scan_id,
            "verdict": verdict,
            "reasons": reasons,
            "redacted_text": redacted,
            "latency_ms": latency_ms,
        }

    def scan_output(self, text: str, policy: PolicyDocument) -> dict[str, Any]:
        t0 = time.perf_counter()
        scan_id = f"scn_{uuid.uuid4().hex[:12]}"
        reasons: list[str] = []
        verdict = "allow"
        redacted = text

        secret_reasons = detect_secrets(text)
        if secret_reasons:
            reasons.extend(secret_reasons)
            if policy.content.output.secrets.action == "block":
                verdict = "block"
            elif policy.content.output.secrets.action == "flag" and verdict == "allow":
                verdict = "flag"

        pii_entities = policy.content.output.pii.entities
        redacted_out, pii_found = redact_pii(text, pii_entities)
        if pii_found:
            reasons.extend([f"pii:{e}" for e in pii_found])
            pii_action = policy.content.output.pii.action
            if pii_action == "block":
                verdict = "block"
            elif pii_action == "redact":
                redacted = redacted_out
                if verdict == "allow":
                    verdict = "redact"
            elif pii_action == "flag" and verdict == "allow":
                verdict = "flag"

        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "scan_id": scan_id,
            "verdict": verdict,
            "reasons": reasons,
            "redacted_text": redacted,
            "latency_ms": latency_ms,
        }

    def scan_tool_result(self, text: str, policy: PolicyDocument) -> dict[str, Any]:
        t0 = time.perf_counter()
        scan_id = f"scn_{uuid.uuid4().hex[:12]}"
        reasons: list[str] = []
        verdict = "allow"

        if policy.content.tool_results.scan:
            score, inj_reasons = score_injection(text)
            if score >= policy.content.tool_results.injection_threshold:
                reasons.extend(inj_reasons)
                verdict = policy.content.tool_results.action

        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "scan_id": scan_id,
            "verdict": verdict,
            "reasons": reasons,
            "redacted_text": text,
            "latency_ms": latency_ms,
        }
