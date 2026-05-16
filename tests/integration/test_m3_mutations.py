"""Integration tests for the v0.2 M3 per-vuln state-transition mutations.

Covers the three new partition actions + the permission-denied shape from E6.
"""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from gitlab_dap_vuln_orchestrator.api.client import GitlabClient
from gitlab_dap_vuln_orchestrator.api.version import (
    Capabilities,
    Deployment,
    GitlabVersion,
)
from gitlab_dap_vuln_orchestrator.config import AutoDismissFP
from gitlab_dap_vuln_orchestrator.domain import (
    Classification,
    PartitionAction,
    ResolutionKind,
)
from gitlab_dap_vuln_orchestrator.domain.triage import PartitionDecision
from gitlab_dap_vuln_orchestrator.domain.vulnerability import Vulnerability
from gitlab_dap_vuln_orchestrator.orchestrator import (
    Orchestrator,
    OrchestratorContext,
    TriageResult,
)


def _vuln(gid: str, *, state: str = "DETECTED", resolved: bool = False) -> Vulnerability:
    return Vulnerability(
        gid=gid,
        title="x",
        severity="HIGH",
        state=state,
        report_type="SAST",
        false_positive_flag=(state == "DETECTED"),
        location_file="a.rb",
        location_start_line="1",
        primary_cwe="CWE-79",
        scanner_name="S",
        has_linked_issue=False,
        has_linked_mr=False,
        resolved_on_default_branch=resolved,
    )


def _ctx(mock_session, *, auto_dismiss_fp: AutoDismissFP | None = None) -> OrchestratorContext:
    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    return OrchestratorContext(
        client=client,
        version=GitlabVersion(
            18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
        ),
        project_path="g/p",
        max_vulns=10,
        auto_dismiss_fp=auto_dismiss_fp or AutoDismissFP(),
    )


def _confirm_ok_response() -> MagicMock:
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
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
    return resp


def _dismiss_ok_response() -> MagicMock:
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
        "data": {
            "vulnerabilityDismiss": {
                "vulnerability": {
                    "id": "gid://gitlab/Vulnerability/1",
                    "state": "DISMISSED",
                    "dismissalReason": "FALSE_POSITIVE",
                    "dismissedAt": "2026-05-11T10:00:00Z",
                },
                "errors": [],
            }
        }
    }
    return resp


def _resolve_ok_response() -> MagicMock:
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
        "data": {
            "vulnerabilityResolve": {
                "vulnerability": {
                    "id": "gid://gitlab/Vulnerability/1",
                    "state": "RESOLVED",
                    "resolvedAt": "2026-05-11T10:00:00Z",
                },
                "errors": [],
            }
        }
    }
    return resp


def _permission_denied_response(result_key: str) -> MagicMock:
    """The E6 permission-denied shape: errors[].message = "...don't have permission..."
    with the mutation payload set to null."""
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
        "data": {result_key: None},
        "errors": [
            {
                "message": (
                    "The resource that you are attempting to access does not "
                    "exist or you don't have permission to perform this action"
                ),
                "locations": [{"line": 1, "column": 12}],
                "path": [result_key],
            }
        ],
    }
    return resp


def test_dismiss_via_fp_flag_calls_mutation_with_five_field_comment(mock_session):
    mock_session.post.return_value = _dismiss_ok_response()
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/sox-Q2-2026",
        attested_by="compliance-jane",
        attested_at="2026-05-15T10:00:00Z",
        threshold=0.9,
    )
    orch = Orchestrator(_ctx(mock_session, auto_dismiss_fp=adf))
    vulns = [_vuln("gid://gitlab/Vulnerability/1")]
    triage = [
        TriageResult(
            vuln_gid=vulns[0].gid,
            classification=Classification.FP,
            reasoning_text="false positive — input is in a temp dir",
            ai_session_url="u",
            latency_seconds=1.0,
            flag_status="DETECTED_AS_FP",
            flag_confidence_score=0.95,
        )
    ]
    decisions = [
        PartitionDecision(
            vuln_gid=vulns[0].gid,
            action=PartitionAction.DISMISS_VIA_FP_FLAG,
            batch_key=None,
            reason="FP confidence=0.95 >= threshold=0.90",
        )
    ]
    outcomes = orch.resolve(
        vulns, decisions, triage, project_id=42, run_id="testrun-fp"
    )
    assert len(outcomes) == 1
    assert outcomes[0].kind == ResolutionKind.DISMISSED
    # 5-field comment present in the mutation body.
    body = mock_session.post.call_args.kwargs["json"]
    comment = body["variables"]["comment"]
    assert "Action: FP-DISMISS" in comment
    assert "run_id=testrun-fp" in comment
    assert "orchestrator=" in comment
    assert "attestation=https://example.com/sox-Q2-2026" in comment
    assert "rationale=" in comment


def test_confirm_and_remediate_calls_confirm_mutation(mock_session):
    """v0.2 M4: CONFIRM_AND_REMEDIATE issues 3 POSTs per vuln:
      1. vulnerabilityConfirm GraphQL
      2. REST POST /api/v4/projects/:id/issues (M4)
      3. vulnerabilityIssueLinkCreate GraphQL (M4)
    """
    issue_create_resp = MagicMock(status_code=201)
    issue_create_resp.headers = {}
    issue_create_resp.json.return_value = {
        "id": 9001,
        "iid": 1,
        "web_url": "https://x/issues/1",
        "title": "Investigate vulnerability: x",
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
                        "issue": {"iid": 1, "webUrl": "https://x/issues/1"},
                    }
                ],
                "errors": [],
            }
        }
    }
    mock_session.post.side_effect = [_confirm_ok_response(), issue_create_resp, link_resp]
    orch = Orchestrator(_ctx(mock_session))
    vulns = [_vuln("gid://gitlab/Vulnerability/1")]
    triage = [
        TriageResult(
            vuln_gid=vulns[0].gid,
            classification=Classification.TP,
            reasoning_text="exploitable input flows directly into eval()",
            ai_session_url="u",
            latency_seconds=1.0,
            flag_status="DETECTED_AS_NOT_FP",
            flag_confidence_score=0.05,
        )
    ]
    decisions = [
        PartitionDecision(
            vuln_gid=vulns[0].gid,
            action=PartitionAction.CONFIRM_AND_REMEDIATE,
            batch_key=None,
            reason="TP from DAP flow",
        )
    ]
    outcomes = orch.resolve(
        vulns, decisions, triage, project_id=42, run_id="testrun-tp"
    )
    # M4: CONFIRMED + ISSUE_LINKED outcomes.
    assert len(outcomes) == 2
    assert outcomes[0].kind == ResolutionKind.CONFIRMED
    assert outcomes[1].kind == ResolutionKind.ISSUE_LINKED
    assert outcomes[1].artifact_url == "https://x/issues/1"
    # First call is the confirm mutation — assert 5-field comment shape on it.
    first_call = mock_session.post.call_args_list[0]
    confirm_body = first_call.kwargs["json"]
    comment = confirm_body["variables"]["comment"]
    assert "Action: CONFIRM" in comment
    assert "attestation=n/a" in comment  # CONFIRM does not require attestation


def test_resolve_detected_gone_calls_resolve_mutation(mock_session):
    mock_session.post.return_value = _resolve_ok_response()
    orch = Orchestrator(_ctx(mock_session))
    vulns = [_vuln("gid://gitlab/Vulnerability/1", state="CONFIRMED", resolved=True)]
    triage: list[TriageResult] = []
    decisions = [
        PartitionDecision(
            vuln_gid=vulns[0].gid,
            action=PartitionAction.RESOLVE_DETECTED_GONE,
            batch_key=None,
            reason="resolvedOnDefaultBranch=true",
        )
    ]
    outcomes = orch.resolve(
        vulns, decisions, triage, project_id=42, run_id="testrun-resolve"
    )
    assert len(outcomes) == 1
    assert outcomes[0].kind == ResolutionKind.RESOLVED
    body = mock_session.post.call_args.kwargs["json"]
    comment = body["variables"]["comment"]
    assert "Action: RESOLVE" in comment


def test_dismiss_permission_denied_emits_dismiss_failed_permission(mock_session):
    mock_session.post.return_value = _permission_denied_response("vulnerabilityDismiss")
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="x",
        attested_by="other-human",
        attested_at="2026-05-15T10:00:00Z",
    )
    orch = Orchestrator(_ctx(mock_session, auto_dismiss_fp=adf))
    vulns = [_vuln("gid://gitlab/Vulnerability/1")]
    triage = [
        TriageResult(
            vuln_gid=vulns[0].gid,
            classification=Classification.FP,
            reasoning_text="",
            ai_session_url="",
            latency_seconds=0.0,
        )
    ]
    decisions = [
        PartitionDecision(
            vuln_gid=vulns[0].gid,
            action=PartitionAction.DISMISS_VIA_FP_FLAG,
            batch_key=None,
            reason="forced for test",
        )
    ]
    # graphql() raises RuntimeError on response['errors'] populated — patch
    # to read the raw body via .json() path instead. Actually the client.graphql
    # raises on errors[]; route around it by returning empty errors at the
    # GraphQL level but null mutation payload (which is how GitLab actually
    # returns permission errors for some mutations).
    mock_session.post.return_value.json.return_value = {
        "data": {
            "vulnerabilityDismiss": {
                "vulnerability": None,
                "errors": [
                    "The resource that you are attempting to access does not "
                    "exist or you don't have permission to perform this action",
                ],
            }
        }
    }
    outcomes = orch.resolve(
        vulns, decisions, triage, project_id=42, run_id="testrun-perm"
    )
    assert len(outcomes) == 1
    assert outcomes[0].kind == ResolutionKind.DISMISS_FAILED_PERMISSION
    assert outcomes[0].error is not None
    assert "don't have permission" in outcomes[0].error


def _toplevel_perm_error_response() -> MagicMock:
    """The E6 shape: GitLab returns the permission-denied error at the
    GraphQL TOP-LEVEL (response.errors[]) rather than inside the mutation
    payload's userErrors. Live-observed on fixture-instance 18.10.6."""
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
        "data": None,
        "errors": [
            {
                "message": (
                    "The resource that you are attempting to access does not "
                    "exist or you don't have permission to perform this action"
                ),
                "locations": [{"line": 3, "column": 3}],
                "path": ["vulnerabilityConfirm"],
            }
        ],
    }
    return resp


def _toplevel_unknown_error_response() -> MagicMock:
    """Top-level GraphQL error that is NOT permission-shape (e.g. transient
    server error, schema drift, malformed body). Alpha4 regression: alpha3
    mis-classified these as `*_FAILED_PERMISSION` due to the degenerate
    ternary at resolve.py:360."""
    resp = MagicMock(status_code=200)
    resp.headers = {}
    resp.json.return_value = {
        "data": None,
        "errors": [
            {
                "message": "Internal server error: database connection reset",
                "locations": [{"line": 3, "column": 3}],
                "path": ["vulnerabilityConfirm"],
            }
        ],
    }
    return resp


@pytest.mark.parametrize(
    ("action", "expected_perm_kind", "expected_unknown_kind"),
    [
        (
            PartitionAction.CONFIRM_AND_REMEDIATE,
            ResolutionKind.CONFIRM_FAILED_PERMISSION,
            ResolutionKind.CONFIRM_FAILED_UNKNOWN,
        ),
        (
            PartitionAction.DISMISS_VIA_FP_FLAG,
            ResolutionKind.DISMISS_FAILED_PERMISSION,
            ResolutionKind.DISMISS_FAILED_UNKNOWN,
        ),
        (
            PartitionAction.RESOLVE_DETECTED_GONE,
            ResolutionKind.RESOLVE_FAILED_PERMISSION,
            ResolutionKind.RESOLVE_FAILED_UNKNOWN,
        ),
    ],
)
def test_toplevel_graphql_permission_error_routes_to_failed_permission(
    mock_session, action, expected_perm_kind, expected_unknown_kind
):
    """E6 regression (2026-05-16) — exercised across all three mutations.

    GitLab returns the permission-denied error at the GraphQL TOP-LEVEL
    (response.errors[]); the orchestrator must classify into the
    action-specific `*_FAILED_PERMISSION` outcome, not crash.
    """
    del expected_unknown_kind  # paired only for the non-permission test below
    mock_session.post.return_value = _toplevel_perm_error_response()

    # FP_DISMISS path requires attested mode; build it on demand so the same
    # parametrized test covers all three actions without separate fixtures.
    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/test",
        attested_by="other-human",
        attested_at="2026-05-15T10:00:00Z",
    )
    orch = Orchestrator(_ctx(mock_session, auto_dismiss_fp=adf))
    vulns = [_vuln("gid://gitlab/Vulnerability/1")]
    triage = [
        TriageResult(
            vuln_gid=vulns[0].gid,
            classification=Classification.TP,
            reasoning_text="exploitable",
            ai_session_url="u",
            latency_seconds=1.0,
        )
    ]
    decisions = [
        PartitionDecision(
            vuln_gid=vulns[0].gid,
            action=action,
            batch_key=None,
            reason="forced for test",
        )
    ]
    outcomes = orch.resolve(
        vulns, decisions, triage, project_id=42, run_id="testrun-toplevel-perm"
    )
    assert len(outcomes) == 1
    assert outcomes[0].kind == expected_perm_kind
    assert outcomes[0].error is not None
    assert "don't have permission" in outcomes[0].error


@pytest.mark.parametrize(
    ("action", "expected_perm_kind", "expected_unknown_kind"),
    [
        (
            PartitionAction.CONFIRM_AND_REMEDIATE,
            ResolutionKind.CONFIRM_FAILED_PERMISSION,
            ResolutionKind.CONFIRM_FAILED_UNKNOWN,
        ),
        (
            PartitionAction.DISMISS_VIA_FP_FLAG,
            ResolutionKind.DISMISS_FAILED_PERMISSION,
            ResolutionKind.DISMISS_FAILED_UNKNOWN,
        ),
        (
            PartitionAction.RESOLVE_DETECTED_GONE,
            ResolutionKind.RESOLVE_FAILED_PERMISSION,
            ResolutionKind.RESOLVE_FAILED_UNKNOWN,
        ),
    ],
)
def test_toplevel_graphql_unknown_error_routes_to_failed_unknown(
    mock_session, action, expected_perm_kind, expected_unknown_kind
):
    """Alpha4 BLOCKER regression (2026-05-16 — qa + agent findings):
    a non-permission top-level RuntimeError (network glitch, transient
    server error, schema drift) MUST route to `*_FAILED_UNKNOWN`, NOT
    to `*_FAILED_PERMISSION`. Alpha3's degenerate ternary
    (`outcome_kind = failure_kind if permission_denied else failure_kind`)
    silently mis-bucketed every such error as permission-shape.
    """
    del expected_perm_kind  # paired only for the permission test above
    mock_session.post.return_value = _toplevel_unknown_error_response()

    adf = AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/test",
        attested_by="other-human",
        attested_at="2026-05-15T10:00:00Z",
    )
    orch = Orchestrator(_ctx(mock_session, auto_dismiss_fp=adf))
    vulns = [_vuln("gid://gitlab/Vulnerability/1")]
    triage = [
        TriageResult(
            vuln_gid=vulns[0].gid,
            classification=Classification.TP,
            reasoning_text="exploitable",
            ai_session_url="u",
            latency_seconds=1.0,
        )
    ]
    decisions = [
        PartitionDecision(
            vuln_gid=vulns[0].gid,
            action=action,
            batch_key=None,
            reason="forced for test",
        )
    ]
    outcomes = orch.resolve(
        vulns, decisions, triage, project_id=42, run_id="testrun-toplevel-unknown"
    )
    assert len(outcomes) == 1
    assert outcomes[0].kind == expected_unknown_kind
    assert outcomes[0].error is not None
    assert "Internal server error" in outcomes[0].error
    # The bug-class: ensure the error did NOT get bucketed as permission.
    assert outcomes[0].kind != ResolutionKind.CONFIRM_FAILED_PERMISSION
    assert outcomes[0].kind != ResolutionKind.DISMISS_FAILED_PERMISSION
    assert outcomes[0].kind != ResolutionKind.RESOLVE_FAILED_PERMISSION
