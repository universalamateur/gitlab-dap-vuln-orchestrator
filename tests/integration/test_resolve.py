"""Integration test for Stages 3-4 — partition + state-transition mutations + M4 issue."""
from __future__ import annotations

from unittest.mock import MagicMock

from gitlab_dap_vuln_orchestrator.api.client import GitlabClient
from gitlab_dap_vuln_orchestrator.api.version import (
    Capabilities,
    Deployment,
    GitlabVersion,
)
from gitlab_dap_vuln_orchestrator.domain import (
    Classification,
    PartitionAction,
    ResolutionKind,
)
from gitlab_dap_vuln_orchestrator.domain.vulnerability import Vulnerability
from gitlab_dap_vuln_orchestrator.orchestrator import (
    Orchestrator,
    OrchestratorContext,
    TriageResult,
)


def _vuln(gid: str, file: str = "a.rb", fp: bool = False) -> Vulnerability:
    return Vulnerability(
        gid=gid,
        title="x",
        severity="HIGH",
        state="DETECTED",
        report_type="SAST",
        false_positive_flag=fp,
        location_file=file,
        location_start_line="1",
        primary_cwe="CWE-79",
        scanner_name="S",
        has_linked_issue=False,
        has_linked_mr=False,
        web_url="https://gitlab.example.com/g/p/-/security/vulnerabilities/1",
    )


def _ctx(mock_session, *, mode: str = "never") -> OrchestratorContext:
    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    return OrchestratorContext(
        client=client,
        version=GitlabVersion(
            18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
        ),
        project_path="g/p",
        max_vulns=10,
        auto_dismiss_mode=mode,
    )


def _confirm_response(vuln_gid: str) -> MagicMock:
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
        "data": {
            "vulnerabilityConfirm": {
                "vulnerability": {
                    "id": vuln_gid,
                    "state": "CONFIRMED",
                    "confirmedAt": "2026-05-11T10:00:00Z",
                },
                "errors": [],
            }
        }
    }
    return resp


def _link_response() -> MagicMock:
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
        "data": {
            "vulnerabilityIssueLinkCreate": {
                "issueLinks": [
                    {
                        "id": "gid://gitlab/IssueLink/1",
                        "linkType": "CREATED",
                        "issue": {"iid": 9, "webUrl": "https://x/issues/9"},
                    }
                ],
                "errors": [],
            }
        }
    }
    return resp


def _issue_create_response(iid: int) -> MagicMock:
    resp = MagicMock(status_code=201)
    resp.headers = {}
    resp.json.return_value = {
        "id": 9001,
        "iid": iid,
        "web_url": f"https://x/issues/{iid}",
        "title": "Investigate vulnerability: x",
        "confidential": True,
    }
    return resp


def test_partition_then_resolve_confirms_each_tp_and_creates_issues(mock_session):
    """v0.2 M4: 2 TP vulns → partition CONFIRM_AND_REMEDIATE → resolve calls
    vulnerabilityConfirm + REST POST /issues + vulnerabilityIssueLinkCreate per vuln.

    For each vuln, the mock_session sees:
      1. POST /api/graphql  (vulnerabilityConfirm)
      2. POST /api/v4/projects/:id/issues  (issue create)
      3. POST /api/graphql  (vulnerabilityIssueLinkCreate)
    """
    side_effects: list[MagicMock] = []
    vulns = [
        _vuln("gid://gitlab/Vulnerability/1", "a.rb"),
        _vuln("gid://gitlab/Vulnerability/2", "b.rb"),
    ]
    for i, v in enumerate(vulns, start=1):
        side_effects.extend(
            [_confirm_response(v.gid), _issue_create_response(i), _link_response()]
        )
    mock_session.post.side_effect = side_effects

    orch = Orchestrator(_ctx(mock_session))
    triage_results = [
        TriageResult(
            vuln_gid=v.gid,
            classification=Classification.TP,
            reasoning_text="exploitable",
            ai_session_url="u",
            latency_seconds=1.0,
        )
        for v in vulns
    ]
    decisions = orch.partition(vulns, triage_results)
    assert all(d.action == PartitionAction.CONFIRM_AND_REMEDIATE for d in decisions)

    outcomes = orch.resolve(
        vulns, decisions, triage_results, project_id=42, run_id="testrun-001"
    )
    # 2 vulns x 2 outcomes each (CONFIRMED + ISSUE_LINKED) = 4 outcomes
    assert len(outcomes) == 4
    confirmed = [o for o in outcomes if o.kind == ResolutionKind.CONFIRMED]
    linked = [o for o in outcomes if o.kind == ResolutionKind.ISSUE_LINKED]
    assert len(confirmed) == 2
    assert len(linked) == 2
    # Each ISSUE_LINKED outcome carries the issue web_url.
    for o in linked:
        assert o.artifact_url and o.artifact_url.startswith("https://x/issues/")


def test_resolve_skips_issue_create_when_confirm_fails_permission(mock_session):
    """M4: a CONFIRM permission denial must not attempt issue creation."""
    deny_resp = MagicMock(status_code=200)
    deny_resp.headers = {}
    deny_resp.json.return_value = {
        "data": {
            "vulnerabilityConfirm": {
                "vulnerability": None,
                "errors": [
                    {
                        "message": (
                            "The resource that you are attempting to access does "
                            "not exist or you don't have permission to perform "
                            "this action"
                        )
                    }
                ],
            }
        }
    }
    mock_session.post.return_value = deny_resp

    orch = Orchestrator(_ctx(mock_session))
    vulns = [_vuln("gid://gitlab/Vulnerability/1", "a.rb")]
    triage_results = [
        TriageResult(
            vuln_gid=vulns[0].gid,
            classification=Classification.TP,
            reasoning_text="exploitable",
            ai_session_url="u",
            latency_seconds=1.0,
        )
    ]
    decisions = orch.partition(vulns, triage_results)
    outcomes = orch.resolve(
        vulns, decisions, triage_results, project_id=42, run_id="testrun-perm"
    )
    # Only the failure outcome; no follow-up ISSUE_LINKED.
    assert len(outcomes) == 1
    assert outcomes[0].kind == ResolutionKind.CONFIRM_FAILED_PERMISSION
    # Only the GraphQL confirm call was attempted; no /issues POST.
    assert mock_session.post.call_count == 1


def test_partition_then_resolve_writes_rendered_body_into_issue_post(mock_session):
    """Peer-dev M4 NB #9: assert the issue-create POST description carries the
    rendered body (section headers + run_id), not an empty string.
    """
    vulns = [_vuln("gid://gitlab/Vulnerability/1", "a.rb")]
    mock_session.post.side_effect = [
        _confirm_response(vulns[0].gid),
        _issue_create_response(1),
        _link_response(),
    ]
    orch = Orchestrator(_ctx(mock_session))
    triage_results = [
        TriageResult(
            vuln_gid=vulns[0].gid,
            classification=Classification.TP,
            reasoning_text="exploitable",
            ai_session_url="u",
            latency_seconds=1.0,
        )
    ]
    decisions = orch.partition(vulns, triage_results)
    orch.resolve(
        vulns, decisions, triage_results, project_id=42, run_id="testrun-body"
    )
    # Second POST is the REST issue create — inspect its `description` field.
    issue_post = mock_session.post.call_args_list[1]
    body = issue_post.kwargs["json"]
    assert body["confidential"] is True
    description = body["description"]
    # The rendered body has the expected section headers + run_id back-reference.
    assert "Issue created from vulnerability" in description
    assert "### Scanner" in description
    assert "### Orchestrator FP-detection reasoning" in description
    assert "testrun-body" in description
    # The footer disclaimer is present.
    assert "operational artifact" in description


def test_dry_run_skips_all_state_mutating_calls(mock_session):
    """M7 + E16: dry_run=True produces ZERO POST/PUT/DELETE calls.

    All state-mutating side effects (DAP trigger, vulnerabilityConfirm,
    REST issue create, vulnerabilityIssueLinkCreate) must short-circuit.
    The outcomes still surface synthetic results so the run-report shows
    "what would have happened."
    """
    # No mock_session.post side_effect/return_value — if the test calls
    # post() it returns a MagicMock with status_code=MagicMock (which is
    # truthy and >= 400), so any leaked call would fail loudly.
    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    ctx = OrchestratorContext(
        client=client,
        version=GitlabVersion(
            18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
        ),
        project_path="g/p",
        max_vulns=10,
        dry_run=True,
    )
    orch = Orchestrator(ctx)
    vulns = [_vuln("gid://gitlab/Vulnerability/1", "a.rb")]
    triage_results = [
        TriageResult(
            vuln_gid=vulns[0].gid,
            classification=Classification.TP,
            reasoning_text="exploitable",
            ai_session_url="u",
            latency_seconds=1.0,
        )
    ]
    decisions = orch.partition(vulns, triage_results)
    outcomes = orch.resolve(
        vulns, decisions, triage_results, project_id=42, run_id="testrun-dry"
    )
    # 2 outcomes: CONFIRMED + ISSUE_LINKED (synthetic). Zero POSTs.
    assert mock_session.post.call_count == 0
    assert len(outcomes) == 2
    assert outcomes[0].kind == ResolutionKind.CONFIRMED
    assert outcomes[1].kind == ResolutionKind.ISSUE_LINKED
    assert outcomes[1].artifact_url == "[DRY RUN - issue not created]"


def test_resolve_human_review_recorded_as_outcome(mock_session):
    """UNDETERMINED partitions land as HUMAN_DEFERRED outcomes."""
    orch = Orchestrator(_ctx(mock_session))
    vulns = [_vuln("gid://gitlab/Vulnerability/1")]
    triage_results = [
        TriageResult(
            vuln_gid=vulns[0].gid,
            classification=Classification.UNDETERMINED,
            reasoning_text="",
            ai_session_url="",
            latency_seconds=0.0,
        )
    ]
    decisions = orch.partition(vulns, triage_results)
    assert decisions[0].action == PartitionAction.HUMAN_REVIEW

    outcomes = orch.resolve(
        vulns, decisions, triage_results, project_id=42, run_id="testrun-003"
    )
    assert len(outcomes) == 1
    assert outcomes[0].kind == ResolutionKind.HUMAN_DEFERRED
