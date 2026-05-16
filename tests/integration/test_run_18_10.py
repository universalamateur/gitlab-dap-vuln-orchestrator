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
        "gitlab_dap_vuln_orchestrator.stages.triage.time.sleep", lambda _: None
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
                "latestFlag": {
                    "origin": "ai_sast_fp_detection",
                    "description": "exploitable: input flows directly into eval()",
                    "confidenceScore": 0.95,
                    "status": "detected",
                },
            }
        }
    }

    confirm_resp = MagicMock(status_code=200)
    confirm_resp.headers = {}
    confirm_resp.json.return_value = {
        "data": {
            "vulnerabilityConfirm": {
                "vulnerability": {
                    "id": "gid://gitlab/Vulnerability/1",
                    "state": "CONFIRMED",
                    "confirmedAt": "2026-05-11T10:00:00Z",
                },
                "errors": [],
            }
        }
    }
    issue_create_resp = MagicMock(status_code=201)
    issue_create_resp.headers = {}
    issue_create_resp.json.return_value = {
        "id": 9001,
        "iid": 7,
        "web_url": "https://x/issues/7",
        "title": "Investigate vulnerability: …",
    }
    link_resp = MagicMock(status_code=200)
    link_resp.headers = {}
    link_resp.json.return_value = {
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

    def _post(url, **kwargs):
        if "/duo_workflows/" in url:
            return trigger_resp
        if "/api/v4/projects/" in url and url.endswith("/issues"):
            # M4 REST issue create.
            return issue_create_resp
        # GraphQL — distinguish by query content in the body.
        body = kwargs.get("json") or {}
        query = body.get("query", "") or ""
        if "VulnState" in query or "resolvedAt" in query:
            # Post-action state re-query — fixture vuln hasn't been "fixed" yet.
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
        if "vulnerability(id:" in query and "latestFlag" in query:
            return poll_resp
        if "vulnerabilityConfirm" in query:
            return confirm_resp
        if "vulnerabilityIssueLinkCreate" in query:
            return link_resp
        # Default — Stage 1 SELECT.
        return select_resp

    mock_session.post.side_effect = _post

    orch = Orchestrator(_ctx(mock_session))
    record = orch.run()

    assert record.run_id  # non-empty
    assert record.project_path == "g/p"
    assert record.version.major == 18 and record.version.minor == 10
    # v0.2 M4: fixture vuln is TP from regex fallback → state machine routes
    # DETECTED+TP → CONFIRM_AND_REMEDIATE → vulnerabilityConfirm mutation →
    # CONFIRMED outcome → render issue body → POST /issues → vulnerabilityIssueLinkCreate
    # → ISSUE_LINKED outcome. Two outcomes per TP vuln.
    assert len(record.vulns) == 1
    assert len(record.triage) == 1
    assert len(record.decisions) == 1
    assert record.decisions[0].action == PartitionAction.CONFIRM_AND_REMEDIATE
    assert len(record.outcomes) == 2
    assert record.outcomes[0].kind == ResolutionKind.CONFIRMED
    assert record.outcomes[1].kind == ResolutionKind.ISSUE_LINKED
    assert record.outcomes[1].artifact_url == "https://x/issues/7"
    assert all(o.error is None for o in record.outcomes)
    # Stage 5 VALIDATE re-queries ISSUE_LINKED outcomes (the linked-issue
    # closure depends on MR merge + scanner re-run). The fixture vuln is still
    # DETECTED, so the validation reflects "awaiting fix merge".
    assert len(record.validations) == 1
    assert record.validations[0].post_state == "DETECTED"
    assert record.validations[0].auto_resolved is False


def test_run_id_format_is_timestamped(mock_session, monkeypatch):
    """run_id format: YYYYMMDDTHHMMSSZ-<6-hex>."""
    import re

    monkeypatch.setattr(
        "gitlab_dap_vuln_orchestrator.stages.triage.time.sleep", lambda _: None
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
    # 8 hex chars (32 bits) since v0.2.0-alpha1 (reviewer-secops finding #3).
    assert re.match(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$", record.run_id), record.run_id
    assert record.vulns == []
    assert record.outcomes == []
