"""Header-aware GitLab rate-limit tracker.

Pattern lifted from duo-credit-control (collect.py),
dataclass-ified (no module globals).
"""
from __future__ import annotations

import contextlib
import time
from dataclasses import dataclass


@dataclass
class RateLimit:
    """Mutable; one instance per GitLab session.

    observe() is called after every HTTP response.
    maybe_sleep() is called before the next request.
    """

    remaining: int = 2000
    reset_at: int = 0
    retry_after_seconds: int = 0

    def observe(self, resp) -> None:
        h = resp.headers
        with contextlib.suppress(TypeError, ValueError):
            self.remaining = int(h.get("RateLimit-Remaining", self.remaining))
        with contextlib.suppress(TypeError, ValueError):
            self.reset_at = int(h.get("RateLimit-Reset", self.reset_at))
        retry = h.get("Retry-After")
        if retry is not None:
            try:
                self.retry_after_seconds = int(retry)
            except (TypeError, ValueError):
                self.retry_after_seconds = 0

    def maybe_sleep(self, *, low: int = 20, gentle: int = 100) -> None:
        if self.retry_after_seconds > 0:
            time.sleep(self.retry_after_seconds)
            self.retry_after_seconds = 0
            return
        if self.remaining < low:
            seconds_to_reset = max(0, self.reset_at - int(time.time())) + 1
            time.sleep(seconds_to_reset)
        elif self.remaining < gentle:
            time.sleep(0.1)
