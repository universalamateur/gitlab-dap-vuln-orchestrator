"""End-to-end integration: Orchestrator.run() through Stages 1-4 on 18.10.x."""
from __future__ import annotations

from unittest.mock import MagicMock

from gitlab_dap_vuln_orchestrator.api.client import GitlabClient
from gitlab_dap_vuln_orchestrator.api.version import (
    Capabilities,
    Deployment,
    GitlabVersion,
)
from gitlab_dap_vuln_orchestrator.domain import (
    PartitionAction,
    ResolutionKind,
)
from gitlab_dap_vuln_orchestrator.orchestrator import Orchestrator, OrchestratorContext
from tests.conftest import load_fixture


def _ctx(mock_session) -> OrchestratorContext:
    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    version = GitlabVersion(
        18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
    )
    return OrchestratorContext(
        client=client,
        version=version,
        project_path="g/p",
        max_vulns=10,
        dap_concurrency=1,
        poll_timeout_seconds=10,
        auto_dismiss_mode="never",
    )


def test_run_18_10_select_to_resolve_end_to_end(mock_session, monkeypatch):
    """Full M2 pipeline on a single TP vuln: SELECT → TRIAGE → PARTITION → RESOLVE."""
    monkeypatch.setattr(
        "gitlab_dap_vuln_orchestrator.orchestrator.time.sleep", lambda _: None
    )

    select_resp = MagicMock(status_code=200)
    select_resp.headers = {}
    select_resp.json.return_value = load_fixture("graphql/select_one_page.json")

    trigger_resp = MagicMock(status_code=200)
    trigger_resp.headers = {}
    trigger_resp.json.return_value = {"id": 1, "session_url": "u"}

    poll_resp = MagicMock(status_code=200)
    poll_resp.headers = {}
    poll_resp.json.return_value = {
        "data": {
            "vulnerability": {
                "id": "x",
                "falsePositive": False,
                "aiReasoningText": "exploitable: input flows directly into eval()",
            }
        }
    }

    create_issue_resp = MagicMock(status_code=200)
    create_issue_resp.headers = {}
    create_issue_resp.json.return_value = {
        "data": {
            "vulnerabilitiesCreateIssue": {
                "issue": {"iid": 7, "webUrl": "https://x/issues/7", "title": "auto"},
                "errors": [],
            }
        }
    }

    def _post(url, **kwargs):
        if "/duo_workflows/" in url:
            return trigger_resp
        # GraphQL — distinguish by query content in the body.
        body = kwargs.get("json") or {}
        query = body.get("query", "") or ""
        if "VulnState" in query or "resolvedAt" in query:
            # New post-resolve state re-query — return a stub that says DETECTED
            # (the test fixture vuln hasn't been "fixed" yet).
            state_resp = MagicMock(status_code=200)
            state_resp.headers = {}
            state_resp.json.return_value = {
                "data": {
                    "vulnerability": {
                        "id": "gid://gitlab/Vulnerability/1",
                        "state": "DETECTED",
                        "resolvedAt": None,
                    }
                }
            }
            return state_resp
        if "vulnerability(id:" in query and "aiReasoningText" in query:
            return poll_resp
        if "vulnerabilitiesCreateIssue" in query:
            return create_issue_resp
        # Default — Stage 1 SELECT.
        return select_resp

    mock_session.post.side_effect = _post

    orch = Orchestrator(_ctx(mock_session))
    record = orch.run()

    assert record.run_id  # non-empty
    assert record.project_path == "g/p"
    assert record.version.major == 18 and record.version.minor == 10
    # Fixture has one vuln; reasoning says "exploitable" → TP → V1 path → CREATE_ISSUE.
    assert len(record.vulns) == 1
    assert len(record.triage) == 1
    assert len(record.decisions) == 1
    assert record.decisions[0].action == PartitionAction.CREATE_ISSUE
    assert len(record.outcomes) == 1
    assert record.outcomes[0].kind == ResolutionKind.ISSUE_LINKED
    assert record.outcomes[0].artifact_url == "https://x/issues/7"
    # Stage 5 VALIDATE: one ISSUE_LINKED outcome → one ValidationResult.
    assert len(record.validations) == 1
    assert record.validations[0].auto_resolved is False


def test_run_id_format_is_timestamped(mock_session, monkeypatch):
    """run_id format: YYYYMMDDTHHMMSSZ-<6-hex>."""
    import re

    monkeypatch.setattr(
        "gitlab_dap_vuln_orchestrator.orchestrator.time.sleep", lambda _: None
    )

    select_resp = MagicMock(status_code=200)
    select_resp.headers = {}
    select_resp.json.return_value = {
        "data": {
            "project": {
                "id": "gid://gitlab/Project/100",
                "vulnerabilities": {
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                    "nodes": [],
                },
            }
        }
    }
    mock_session.post.return_value = select_resp

    orch = Orchestrator(_ctx(mock_session))
    record = orch.run()
    assert re.match(r"^\d{8}T\d{6}Z-[0-9a-f]{6}$", record.run_id), record.run_id
    assert record.vulns == []
    assert record.outcomes == []
