"""Lightweight Python SDK for AgentGate (<300 LOC)."""

from __future__ import annotations

from typing import Any, Callable, Literal
import httpx


class AgentGateError(Exception):
    pass


class AgentGateClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        policy_name: str = "default",
        on_error: Literal["fail_open", "fail_closed"] = "fail_open",
        timeout_s: float = 0.8,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.policy_name = policy_name
        self.on_error = on_error
        self._client = httpx.Client(
            base_url=self.base_url,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=timeout_s,
            transport=transport,
        )

    def scan_input(self, text: str, policy_name: str | None = None) -> dict[str, Any]:
        return self._post("/v1/scan/input", {"text": text, "policy_name": policy_name or self.policy_name}, fallback_text=text)

    def scan_output(self, text: str, policy_name: str | None = None) -> dict[str, Any]:
        return self._post("/v1/scan/output", {"text": text, "policy_name": policy_name or self.policy_name}, fallback_text=text)

    def scan_tool_call(
        self,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        session_id: str | None = None,
    ) -> dict[str, Any]:
        try:
            resp = self._client.post(
                "/v1/scan/tool-call",
                json={
                    "agent_id": agent_id,
                    "tool_name": tool_name,
                    "arguments": arguments,
                    "session_id": session_id,
                    "policy_name": self.policy_name,
                },
            )
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            raise AgentGateError(f"Tool-call gate failed closed: {exc}") from exc

    def wrap(self, llm_call: Callable[[str], str]) -> Callable[[str], dict[str, Any]]:
        def _wrapped(user_prompt: str) -> dict[str, Any]:
            in_scan = self.scan_input(user_prompt)
            if in_scan["verdict"] == "block":
                return {"blocked": True, "stage": "input", "scan": in_scan, "output": None}
            raw_out = llm_call(in_scan["redacted_text"])
            out_scan = self.scan_output(raw_out)
            if out_scan["verdict"] == "block":
                return {"blocked": True, "stage": "output", "scan": out_scan, "output": None}
            return {"blocked": False, "stage": "done", "scan": out_scan, "output": out_scan["redacted_text"]}

        return _wrapped

    def _post(self, path: str, payload: dict[str, Any], fallback_text: str) -> dict[str, Any]:
        try:
            resp = self._client.post(path, json=payload)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            if self.on_error == "fail_closed":
                raise AgentGateError(f"AgentGate scan failed closed: {exc}") from exc
            return {"scan_id": "sdk_failopen", "verdict": "allow", "reasons": ["sdk_fail_open"], "redacted_text": fallback_text, "latency_ms": 0.0}
