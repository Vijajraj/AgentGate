"""Test helper to load sdk-python without packaging issues."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import httpx

_SDK_PATH = Path(__file__).resolve().parent.parent / "sdk-python" / "agentgate_sdk.py"
_SPEC = importlib.util.spec_from_file_location("agentgate_sdk", _SDK_PATH)
_MOD = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
_SPEC.loader.exec_module(_MOD)


class _SyncASGITransport(httpx.BaseTransport):
    def __init__(self, app) -> None:
        from fastapi.testclient import TestClient

        self._tc = TestClient(app)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        r = self._tc.request(
            request.method,
            str(request.url),
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(status_code=r.status_code, headers=r.headers, content=r.content)


def get_sdk_client(app, api_key: str):
    return _MOD.AgentGateClient(
        base_url="http://testserver",
        api_key=api_key,
        transport=_SyncASGITransport(app),
    )
