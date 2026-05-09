"""Retry helpers — exponential backoff with full jitter, fail-fast on auth.

Improvements over duo-credit-control (enforce.py) retry loop:
1. Fail-fast on 401/403 (no retry).
2. Honor Retry-After header on 429.
3. Classify network errors as connectivity-fatal (caller maps to exit 4).
"""
from __future__ import annotations

import logging
import random
import time
from collections.abc import Callable

import requests

LOG = logging.getLogger(__name__)


class AuthError(Exception):
    """401 or 403; do not retry."""


class ConnectivityError(Exception):
    """DNS/connection failure; do not retry."""


def retry_request(
    fn: Callable[[], requests.Response],
    *,
    max_attempts: int = 3,
    base_delay: float = 1.0,
) -> requests.Response:
    """Call fn() with exponential-with-jitter retry on 5xx and 429.

    Returns the last response on exhaustion (caller decides how to handle).
    Raises AuthError on 401/403 first attempt. Raises ConnectivityError on
    requests.ConnectionError / DNS failure. Raises ValueError on non-positive
    max_attempts (since the function would otherwise have no response to return).
    """
    if max_attempts < 1:
        raise ValueError(f"max_attempts must be >= 1, got {max_attempts}")
    resp: requests.Response | None = None
    for attempt in range(max_attempts):
        try:
            resp = fn()
        except requests.exceptions.ConnectionError as exc:
            raise ConnectivityError(str(exc)) from exc
        if resp.status_code in (401, 403):
            raise AuthError(f"HTTP {resp.status_code}")
        if resp.status_code == 429:
            retry_after = resp.headers.get("Retry-After")
            try:
                delay = float(retry_after) if retry_after else base_delay * (2**attempt)
            except (TypeError, ValueError):
                delay = base_delay * (2**attempt)
            LOG.warning("RATE LIMIT: 429, sleeping %.1fs (attempt %d)", delay, attempt + 1)
            time.sleep(delay)
            continue
        if resp.status_code >= 500:
            delay = base_delay * (2**attempt) + random.uniform(0, 1)
            LOG.warning(
                "WARN: HTTP %d, retrying in %.1fs (attempt %d)",
                resp.status_code,
                delay,
                attempt + 1,
            )
            time.sleep(delay)
            continue
        return resp
    assert resp is not None  # guaranteed by max_attempts >= 1 precondition
    return resp
