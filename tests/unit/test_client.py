"""Unit tests for api.client."""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from gitlab_dap_vuln_orchestrator.api.client import GitlabClient


def _resp(status: int = 200, body: dict | None = None) -> MagicMock:
    r = MagicMock()
    r.status_code = status
    r.headers = {}
    r.json.return_value = body or {}
    return r


def test_client_sends_pat_in_header(mock_session):
    mock_session.post.return_value = _resp(200, {"data": {"project": None}})
    c = GitlabClient(host="https://gitlab.com", token="glpat-XXX", session=mock_session)
    c.graphql("query { foo }", {})
    headers = mock_session.post.call_args.kwargs.get("headers", {})
    assert headers.get("PRIVATE-TOKEN") == "glpat-XXX"


def test_client_graphql_returns_data_dict(mock_session):
    mock_session.post.return_value = _resp(
        200, {"data": {"project": {"id": "gid://gitlab/Project/1"}}}
    )
    c = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    out = c.graphql("query { project(fullPath: $p) { id } }", {"p": "g/p"})
    assert out == {"project": {"id": "gid://gitlab/Project/1"}}


def test_client_graphql_raises_on_errors_array(mock_session):
    mock_session.post.return_value = _resp(200, {"errors": [{"message": "boom"}]})
    c = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    with pytest.raises(RuntimeError, match="boom"):
        c.graphql("query { foo }", {})


def test_client_observes_rate_limit_headers(mock_session):
    resp = _resp(200, {"data": {}})
    resp.headers = {"RateLimit-Remaining": "100", "RateLimit-Reset": "0"}
    mock_session.post.return_value = resp
    c = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    c.graphql("q", {})
    assert c.rate_limit.remaining == 100


def test_client_rest_post_sends_pat_and_json(mock_session):
    mock_session.post.return_value = _resp(200, {"id": 99})
    c = GitlabClient(host="https://gitlab.com", token="glpat-XXX", session=mock_session)
    resp = c.rest_post("/api/v4/ai/duo_workflows/workflows", json={"goal": "x"})
    assert resp.status_code == 200
    call = mock_session.post.call_args
    # URL is host + path; PRIVATE-TOKEN header is set; body is the JSON dict.
    assert call.args[0] == "https://gitlab.com/api/v4/ai/duo_workflows/workflows"
    assert call.kwargs["headers"]["PRIVATE-TOKEN"] == "glpat-XXX"
    assert call.kwargs["json"] == {"goal": "x"}


def test_client_rest_post_observes_rate_limit_headers(mock_session):
    resp = _resp(200, {})
    resp.headers = {"RateLimit-Remaining": "77"}
    mock_session.post.return_value = resp
    c = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    c.rest_post("/api/v4/foo", json={})
    assert c.rate_limit.remaining == 77
