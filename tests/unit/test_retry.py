"""Unit tests for api.retry."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from gitlab_dap_vuln_orchestrator.api.retry import (
    AuthError,
    ConnectivityError,
    retry_request,
)


def _resp(status: int) -> MagicMock:
    r = MagicMock()
    r.status_code = status
    r.headers = {}
    return r


def test_retry_returns_immediately_on_success():
    fn = MagicMock(return_value=_resp(200))
    out = retry_request(fn, max_attempts=3)
    assert out.status_code == 200
    fn.assert_called_once()


def test_retry_raises_auth_error_on_401_no_retry():
    fn = MagicMock(return_value=_resp(401))
    with pytest.raises(AuthError):
        retry_request(fn, max_attempts=3)
    fn.assert_called_once()  # fail-fast


def test_retry_raises_auth_error_on_403_no_retry():
    fn = MagicMock(return_value=_resp(403))
    with pytest.raises(AuthError):
        retry_request(fn, max_attempts=3)
    fn.assert_called_once()


def test_retry_retries_on_5xx_then_succeeds():
    fn = MagicMock(side_effect=[_resp(500), _resp(502), _resp(200)])
    with patch("gitlab_dap_vuln_orchestrator.api.retry.time.sleep"):
        out = retry_request(fn, max_attempts=3)
    assert out.status_code == 200
    assert fn.call_count == 3


def test_retry_exhausts_returns_last_response():
    fn = MagicMock(return_value=_resp(503))
    with patch("gitlab_dap_vuln_orchestrator.api.retry.time.sleep"):
        out = retry_request(fn, max_attempts=3)
    assert out.status_code == 503
    assert fn.call_count == 3


def test_retry_classifies_connection_error_as_connectivity():
    import requests as r

    fn = MagicMock(side_effect=r.exceptions.ConnectionError("DNS fail"))
    with pytest.raises(ConnectivityError):
        retry_request(fn, max_attempts=3)


def test_retry_honors_retry_after_on_429():
    headers_with_retry = MagicMock(headers={"Retry-After": "2"}, status_code=429)
    fn = MagicMock(side_effect=[headers_with_retry, _resp(200)])
    with patch("gitlab_dap_vuln_orchestrator.api.retry.time.sleep") as sleep:
        out = retry_request(fn, max_attempts=3)
    assert out.status_code == 200
    sleep.assert_any_call(2)
