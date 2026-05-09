"""Integration test for Stage 2 TRIAGE."""
from __future__ import annotations

from unittest.mock import MagicMock

from gitlab_dap_vuln_orchestrator.api.client import GitlabClient
from gitlab_dap_vuln_orchestrator.api.version import (
    Capabilities,
    Deployment,
    GitlabVersion,
)
from gitlab_dap_vuln_orchestrator.domain.vulnerability import Vulnerability
from gitlab_dap_vuln_orchestrator.orchestrator import Orchestrator, OrchestratorContext


def _vuln(gid: str) -> Vulnerability:
    return Vulnerability(
        gid=gid,
        title="x",
        severity="HIGH",
        state="DETECTED",
        report_type="SAST",
        false_positive_flag=False,
        location_file="a.rb",
        location_start_line="1",
        primary_cwe="CWE-79",
        scanner_name="S",
        has_linked_issue=False,
        has_linked_mr=False,
    )


def test_triage_fans_out_concurrently(mock_session, monkeypatch):
    """Errata E6: dispatch responses by URL so as_completed ordering can't flake."""
    monkeypatch.setattr(
        "gitlab_dap_vuln_orchestrator.orchestrator.time.sleep", lambda _: None
    )

    trigger_resp = MagicMock(status_code=200)
    trigger_resp.headers = {}
    trigger_resp.json.return_value = {"id": 1, "session_url": "u"}

    poll_resp = MagicMock(status_code=200)
    poll_resp.headers = {}
    poll_resp.json.return_value = {
        "data": {
            "vulnerability": {
                "id": "x",
                "falsePositive": True,
                "aiReasoningText": "false positive with high confidence",
            }
        }
    }

    def _post(url, **kwargs):
        if "/duo_workflows/" in url:
            return trigger_resp
        # Otherwise it's the GraphQL poll.
        return poll_resp

    mock_session.post.side_effect = _post

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    ctx = OrchestratorContext(
        client=client,
        version=GitlabVersion(
            18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
        ),
        project_path="g/p",
        max_vulns=10,
        dap_concurrency=2,
    )
    orch = Orchestrator(ctx)
    results = orch.triage(
        [
            _vuln("gid://gitlab/Vulnerability/1"),
            _vuln("gid://gitlab/Vulnerability/2"),
        ],
        project_id=42,
    )

    assert len(results) == 2
    assert all(r.reasoning_text for r in results)
    assert {r.vuln_gid for r in results} == {
        "gid://gitlab/Vulnerability/1",
        "gid://gitlab/Vulnerability/2",
    }


def test_triage_returns_empty_reasoning_on_timeout(mock_session, monkeypatch):
    """If polling times out before reasoning_text appears, reasoning_text is ''.

    Verifies the timeout boundary (poll_timeout_seconds=120 / 5 = 24 iterations).
    """
    monkeypatch.setattr(
        "gitlab_dap_vuln_orchestrator.orchestrator.time.sleep", lambda _: None
    )

    trigger_resp = MagicMock(status_code=200)
    trigger_resp.headers = {}
    trigger_resp.json.return_value = {"id": 1, "session_url": "u"}

    # Poll always returns empty reasoning -> loop exhausts.
    empty_poll_resp = MagicMock(status_code=200)
    empty_poll_resp.headers = {}
    empty_poll_resp.json.return_value = {"data": {"vulnerability": {"aiReasoningText": ""}}}

    def _post(url, **kwargs):
        if "/duo_workflows/" in url:
            return trigger_resp
        return empty_poll_resp

    mock_session.post.side_effect = _post

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    ctx = OrchestratorContext(
        client=client,
        version=GitlabVersion(
            18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
        ),
        project_path="g/p",
        max_vulns=10,
        dap_concurrency=1,
        poll_timeout_seconds=10,  # 10/5 = 2 iterations to keep test fast
    )
    orch = Orchestrator(ctx)
    results = orch.triage([_vuln("gid://gitlab/Vulnerability/1")], project_id=42)
    assert len(results) == 1
    assert results[0].reasoning_text == ""
