"""Unit tests for api.rate_limit."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

from gitlab_dap_vuln_orchestrator.api.rate_limit import RateLimit


def _resp(remaining: str, reset: str = "0", retry_after: str | None = None) -> MagicMock:
    headers = {"RateLimit-Remaining": remaining, "RateLimit-Reset": reset}
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    r = MagicMock()
    r.headers = headers
    return r


def test_initial_state_safe_defaults():
    rl = RateLimit()
    assert rl.remaining >= 100  # large headroom assumed until first observation


def test_observe_updates_state():
    rl = RateLimit()
    rl.observe(_resp(remaining="42", reset="1747000000"))
    assert rl.remaining == 42
    assert rl.reset_at == 1747000000


def test_maybe_sleep_no_sleep_when_remaining_high():
    rl = RateLimit(remaining=500, reset_at=0)
    with patch("gitlab_dap_vuln_orchestrator.api.rate_limit.time.sleep") as sleep:
        rl.maybe_sleep()
    sleep.assert_not_called()


def test_maybe_sleep_gentle_when_remaining_low():
    rl = RateLimit(remaining=50, reset_at=0)
    with patch("gitlab_dap_vuln_orchestrator.api.rate_limit.time.sleep") as sleep:
        rl.maybe_sleep()
    sleep.assert_called_once_with(0.1)


def test_maybe_sleep_long_when_remaining_critical(monkeypatch):
    monkeypatch.setattr("time.time", lambda: 1000.0)
    rl = RateLimit(remaining=10, reset_at=1010)
    with patch("gitlab_dap_vuln_orchestrator.api.rate_limit.time.sleep") as sleep:
        rl.maybe_sleep()
    # Slept ~ (1010 - 1000) + 1 = 11 s
    assert sleep.call_args[0][0] >= 10


def test_observe_retry_after_takes_priority():
    rl = RateLimit()
    rl.observe(_resp(remaining="0", reset="0", retry_after="3"))
    assert rl.retry_after_seconds == 3


def test_maybe_sleep_fires_and_clears_retry_after():
    """Peer-Dev Minor #3: maybe_sleep honors retry_after_seconds and resets it."""
    rl = RateLimit(remaining=2000, reset_at=0, retry_after_seconds=5)
    with patch("gitlab_dap_vuln_orchestrator.api.rate_limit.time.sleep") as sleep:
        rl.maybe_sleep()
    sleep.assert_called_once_with(5)
    assert rl.retry_after_seconds == 0
