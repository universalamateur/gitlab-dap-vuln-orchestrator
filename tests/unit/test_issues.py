"""Unit tests for api/issues.py — M4 REST + GraphQL issue surface."""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from gitlab_dap_vuln_orchestrator.api.client import GitlabClient
from gitlab_dap_vuln_orchestrator.api.issues import IssueAPI


def test_create_issue_posts_rest_with_confidential_default(mock_session):
    """M4: REST POST /api/v4/projects/:id/issues with `confidential: true` default.

    Mirrors the UI's behavior on the vulnerability-id-prefilled new-issue form
    (FCA SYSC 9.1.1R regulated-records scope; see docs/dap-fp-flow-behavior.md §10.3).
    """
    resp = MagicMock(status_code=201)
    resp.headers = {}
    resp.json.return_value = {
        "id": 9001,
        "iid": 7,
        "web_url": "https://x/issues/7",
        "title": "Investigate vulnerability: SQLi",
        "confidential": True,
    }
    mock_session.post.return_value = resp

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    issues = IssueAPI(client=client)
    created = issues.create_issue(
        project_id=42,
        title="Investigate vulnerability: SQLi",
        description="# body",
    )

    assert created["iid"] == 7
    assert created["web_url"] == "https://x/issues/7"
    posted = mock_session.post.call_args
    assert posted.args[0] == "https://gitlab.com/api/v4/projects/42/issues"
    body = posted.kwargs["json"]
    assert body["title"] == "Investigate vulnerability: SQLi"
    assert body["description"] == "# body"
    assert body["confidential"] is True


def test_create_issue_raises_runtime_error_on_http_error(mock_session):
    """422 (validation failure) is the common create-issue error from GitLab.

    401/403 short-circuit via AuthError in retry_request before the IssueAPI
    surface, so we test the path the orchestrator stage actually has to handle.
    """
    resp = MagicMock(status_code=422)
    resp.headers = {}
    resp.text = "title is too long"
    mock_session.post.return_value = resp

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    issues = IssueAPI(client=client)
    with pytest.raises(RuntimeError, match="Issue create failed HTTP 422"):
        issues.create_issue(project_id=42, title="x", description="y")


def test_link_vuln_to_issue_uses_graphql_mutation(mock_session):
    """M4: vulnerabilityIssueLinkCreate is the primary path (E9 verifies linkType=CREATED)."""
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
        "data": {
            "vulnerabilityIssueLinkCreate": {
                "issueLinks": [
                    {
                        "id": "gid://gitlab/IssueLink/1",
                        "linkType": "CREATED",
                        "issue": {"iid": 7, "webUrl": "https://x/issues/7"},
                    }
                ],
                "errors": [],
            }
        }
    }
    mock_session.post.return_value = resp

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    issues = IssueAPI(client=client)
    payload = issues.link_vuln_to_issue(
        issue_gid="gid://gitlab/Issue/9001",
        vuln_gid="gid://gitlab/Vulnerability/42",
    )

    assert payload["issueLinks"][0]["linkType"] == "CREATED"
    body = mock_session.post.call_args.kwargs["json"]
    variables = body["variables"]
    assert variables["issueId"] == "gid://gitlab/Issue/9001"
    assert variables["ids"] == ["gid://gitlab/Vulnerability/42"]


def test_link_vuln_to_issue_surfaces_mutation_user_errors(mock_session):
    """Peer-dev M4 BLOCKER #1: GraphQL response with populated mutation
    `errors` (userErrors-shape) must be surfaced to caller, not silently swallowed.
    """
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
        "data": {
            "vulnerabilityIssueLinkCreate": {
                "issueLinks": [],
                "errors": ["Issue is already linked to this vulnerability"],
            }
        }
    }
    mock_session.post.return_value = resp

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    issues = IssueAPI(client=client)
    payload = issues.link_vuln_to_issue(
        issue_gid="gid://gitlab/Issue/9001",
        vuln_gid="gid://gitlab/Vulnerability/42",
    )
    assert payload["errors"] == ["Issue is already linked to this vulnerability"]
    assert payload["issueLinks"] == []


def test_link_vuln_to_issue_raises_on_graphql_top_level_errors(mock_session):
    """A GraphQL response with top-level `errors[]` (the syntax-error shape)
    raises RuntimeError via client.graphql. The caller in stages/resolve.py
    catches this and emits a non-blocking warning + ISSUE_LINKED outcome
    with the error string.
    """
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
        "data": None,
        "errors": [{"message": "Argument 'issueId' on InputObject is required"}],
    }
    mock_session.post.return_value = resp

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    issues = IssueAPI(client=client)
    with pytest.raises(RuntimeError, match="GraphQL errors"):
        issues.link_vuln_to_issue(
            issue_gid="gid://gitlab/Issue/9001",
            vuln_gid="gid://gitlab/Vulnerability/42",
        )
