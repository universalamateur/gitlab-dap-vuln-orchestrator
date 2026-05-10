"""Integration test for Stages 3-4 (V1 path: dismiss + create-issue)."""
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


def test_partition_then_resolve_v1_creates_issues_per_file(mock_session):
    """TP vulns in 2 files → 2 file-grouped issues, no dismissals, no rename (n==1)."""
    issue_resp = MagicMock(status_code=200)
    issue_resp.headers = {}
    issue_resp.json.return_value = {
        "data": {
            "vulnerabilitiesCreateIssue": {
                "issue": {"iid": 7, "webUrl": "u", "title": "auto"},
                "errors": [],
            }
        }
    }
    mock_session.post.side_effect = [issue_resp, issue_resp]  # one per file group

    orch = Orchestrator(_ctx(mock_session))
    vulns = [
        _vuln("gid://gitlab/Vulnerability/1", "a.rb"),
        _vuln("gid://gitlab/Vulnerability/2", "b.rb"),
    ]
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
    assert all(d.action == PartitionAction.CREATE_ISSUE for d in decisions)

    outcomes = orch.resolve(
        vulns, decisions, triage_results, project_id=42, run_id="testrun-001"
    )
    assert len(outcomes) == 2
    assert all(o.kind == ResolutionKind.ISSUE_LINKED for o in outcomes)
    # No PUT calls — n==1 per file group.
    mock_session.put.assert_not_called()


def test_resolve_dismiss_comment_includes_run_id_and_sanitized_excerpt(mock_session):
    """Errata E4: dismiss comment carries run_id + sanitized excerpt.

    In v0.1.2, conservative mode is blocked at the CLI/config layer (A1, A2).
    This test exercises the resolve() dismiss path directly by building
    a DISMISS_AS_FP decision manually — simulating a future v0.2 mode where
    dismissal is enabled. The sanitization contract (run_id + HTML-escaped
    excerpt) remains valid regardless of mode.
    """
    from gitlab_dap_vuln_orchestrator.domain.triage import PartitionDecision

    dismiss_resp = MagicMock(status_code=200)
    dismiss_resp.headers = {}
    dismiss_resp.json.return_value = {
        "data": {"vulnerabilitiesDismiss": {"vulnerabilities": [], "errors": []}}
    }
    mock_session.post.return_value = dismiss_resp

    orch = Orchestrator(_ctx(mock_session, mode="never"))
    vulns = [_vuln("gid://gitlab/Vulnerability/1", fp=True)]
    triage_results = [
        TriageResult(
            vuln_gid=vulns[0].gid,
            classification=Classification.FP,
            reasoning_text="false positive with high confidence — <script>alert(1)</script>",
            ai_session_url="u",
            latency_seconds=1.0,
        )
    ]
    # Build the DISMISS_AS_FP decision manually (bypassing partition which
    # would route this to HUMAN_REVIEW under mode=never).
    decisions = [
        PartitionDecision(
            vuln_gid=vulns[0].gid,
            action=PartitionAction.DISMISS_AS_FP,
            batch_key=None,
            reason="test: direct dismiss path",
        )
    ]

    orch.resolve(vulns, decisions, triage_results, project_id=42, run_id="testrun-XYZ")

    body = mock_session.post.call_args.kwargs["json"]
    comment = body["variables"]["comment"]
    assert "testrun-XYZ" in comment
    assert "Triaged by gitlab-dap-vuln-orchestrator" in comment
    # Sanitized: HTML-escaped, no raw <script>
    assert "<script>" not in comment
    assert "&lt;script&gt;" in comment


def test_resolve_chunks_file_with_more_than_100_vulns_and_renames(mock_session):
    """Errata E5: a file with >100 TP vulns splits into N issues, each renamed (k of N)."""
    create_issue_resp = MagicMock(status_code=200)
    create_issue_resp.headers = {}
    create_issue_resp.json.return_value = {
        "data": {
            "vulnerabilitiesCreateIssue": {
                "issue": {"iid": 9, "webUrl": "u", "title": "auto"},
                "errors": [],
            }
        }
    }
    rename_resp = MagicMock(status_code=200)
    rename_resp.headers = {}
    rename_resp.json.return_value = {"id": 9}

    mock_session.post.return_value = create_issue_resp
    mock_session.put.return_value = rename_resp

    orch = Orchestrator(_ctx(mock_session))
    # 150 vulns in the same file → 2 chunks.
    vulns = [_vuln(f"gid://gitlab/Vulnerability/{i}", "a.rb") for i in range(1, 151)]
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
    outcomes = orch.resolve(
        vulns, decisions, triage_results, project_id=42, run_id="testrun-002"
    )
    assert len(outcomes) == 150
    # 2 PUT calls — one per chunk for the title rename.
    assert mock_session.put.call_count == 2
    titles_set = {
        call.kwargs["json"]["title"] for call in mock_session.put.call_args_list
    }
    assert "auto (1 of 2)" in titles_set
    assert "auto (2 of 2)" in titles_set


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


def test_resolve_trigger_resolve_on_v2_emits_human_deferred(mock_session, caplog):
    """Peer-Dev I1 + Tech-Lead F2: TRIGGER_RESOLVE must not be a silent drop.

    Until V2 is wired up (post-18.11 customer upgrade), the outcome list
    stays 1:1 with the decision list by emitting HUMAN_DEFERRED.
    """
    import logging

    client = GitlabClient(host="https://gitlab.com", token="t", session=mock_session)
    ctx = OrchestratorContext(
        client=client,
        version=GitlabVersion(
            18, 11, 0, "18.11.0", Deployment.DEDICATED, Capabilities(True)
        ),  # supports_aiaction_resolve=True triggers V2 partition path
        project_path="g/p",
        max_vulns=10,
        auto_dismiss_mode="never",
    )
    orch = Orchestrator(ctx)
    vulns = [_vuln("gid://gitlab/Vulnerability/1")]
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
    assert decisions[0].action == PartitionAction.TRIGGER_RESOLVE

    with caplog.at_level(logging.WARNING):
        outcomes = orch.resolve(
            vulns, decisions, triage_results, project_id=42, run_id="testrun-trv2"
        )

    assert len(outcomes) == 1
    assert outcomes[0].kind == ResolutionKind.HUMAN_DEFERRED
    assert any(
        "TRIGGER_RESOLVE" in record.message and "V2 path not active" in record.message
        for record in caplog.records
    )
