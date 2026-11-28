"""Sliding-window rate limiter for agent tool calls."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._minute_windows: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._session_counts: dict[tuple[str, str, str], int] = defaultdict(int)

    def check_and_record(
        self,
        tenant_id: str,
        agent_id: str,
        calls_per_minute: int,
        calls_per_session: int,
        session_id: str | None = None,
    ) -> tuple[bool, str | None]:
        now = time.time()
        key = (tenant_id, agent_id)
        with self._lock:
            dq = self._minute_windows[key]
            while dq and now - dq[0] > 60.0:
                dq.popleft()
            if len(dq) >= calls_per_minute:
                return False, f"rate_limit:calls_per_minute({calls_per_minute})"
            if session_id:
                skey = (tenant_id, agent_id, session_id)
                if self._session_counts[skey] >= calls_per_session:
                    return False, f"rate_limit:calls_per_session({calls_per_session})"
                self._session_counts[skey] += 1
            dq.append(now)
            return True, None
