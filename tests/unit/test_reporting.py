"""Unit tests for the JSON + Markdown renderers."""
from __future__ import annotations

import json

import pytest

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
from gitlab_dap_vuln_orchestrator.domain.triage import PartitionDecision
from gitlab_dap_vuln_orchestrator.domain.vulnerability import Vulnerability
from gitlab_dap_vuln_orchestrator.orchestrator import (
    ResolutionOutcome,
    RunRecord,
    TriageResult,
    ValidationResult,
)
from gitlab_dap_vuln_orchestrator.reporting import render_json, render_markdown


@pytest.fixture
def sample_record() -> RunRecord:
    version = GitlabVersion(
        18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
    )
    vulns = [
        Vulnerability(
            gid="gid://gitlab/Vulnerability/1",
            title="SQLi",
            severity="CRITICAL",
            state="DETECTED",
            report_type="SAST",
            false_positive_flag=False,
            location_file="app/users.rb",
            location_start_line="42",
            primary_cwe="CWE-89",
            scanner_name="Semgrep",
            has_linked_issue=False,
            has_linked_mr=False,
            web_url="https://gitlab.com/group/proj/-/security/vulnerabilities/1",
        ),
    ]
    triage = [
        TriageResult(
            vuln_gid="gid://gitlab/Vulnerability/1",
            classification=Classification.TP,
            reasoning_text="this is exploitable: <script>alert(1)</script> [click](javascript:)",
            ai_session_url="https://x/sessions/1",
            latency_seconds=4.2,
        ),
    ]
    decisions = [
        PartitionDecision(
            vuln_gid="gid://gitlab/Vulnerability/1",
            action=PartitionAction.CONFIRM_AND_REMEDIATE,
            batch_key=None,
            reason="TP confirmed",
        ),
    ]
    outcomes = [
        ResolutionOutcome(
            vuln_gid="gid://gitlab/Vulnerability/1",
            kind=ResolutionKind.ISSUE_LINKED,
            artifact_url="https://x/issues/7",
        ),
    ]
    validations = [
        ValidationResult(
            vuln_gid="gid://gitlab/Vulnerability/1",
            post_state="DETECTED",
            auto_resolved=False,
            pipeline_url=None,
            notes="awaiting fix merge + scanner re-run",
        ),
    ]
    return RunRecord(
        run_id="20260512T080000Z-abcdef",
        project_path="g/p",
        version=version,
        vulns=vulns,
        triage=triage,
        decisions=decisions,
        outcomes=outcomes,
        validations=validations,
    )


def test_json_render_keeps_full_unsanitized_reasoning(sample_record):
    """Compliance: JSON keeps verbatim reasoning text (no sanitization)."""
    out = render_json(sample_record)
    parsed = json.loads(out)
    assert parsed["run_id"] == "20260512T080000Z-abcdef"
    # The unsanitized <script> tag must appear verbatim in JSON.
    assert "<script>" in out


def test_json_render_serializes_enums_as_strings(sample_record):
    out = render_json(sample_record)
    parsed = json.loads(out)
    assert parsed["triage"][0]["classification"] == "TP"
    assert parsed["decisions"][0]["action"] == "CONFIRM_AND_REMEDIATE"
    assert parsed["outcomes"][0]["kind"] == "ISSUE_LINKED"
    assert parsed["version"]["deployment"] == "dedicated"


def test_markdown_render_sanitizes_reasoning_excerpt(sample_record):
    out = render_markdown(sample_record)
    # The raw <script> must be HTML-escaped; the javascript: link must be stripped.
    assert "<script>" not in out
    assert "&lt;script&gt;" in out
    assert "javascript:" not in out.lower()


def test_markdown_render_includes_run_header(sample_record):
    out = render_markdown(sample_record)
    assert out.startswith("# Orchestrator run 20260512T080000Z-abcdef")
    assert "**Project:** g/p" in out
    assert "**GitLab version:** 18.10.5 (dedicated)" in out


def test_markdown_render_per_vuln_table_present(sample_record):
    out = render_markdown(sample_record)
    assert "## Per-vuln outcomes" in out
    assert "CWE-89" in out
    assert "Confirmed + remediate" in out
    assert "https://x/issues/7" in out


def test_markdown_render_vuln_cell_is_clickable_link(sample_record):
    """B4: per-vuln Vuln cell renders as a Markdown link when web_url is set."""
    out = render_markdown(sample_record)
    # The numeric short ID is "1" and the URL is from the fixture.
    assert "[1](https://gitlab.com/group/proj/-/security/vulnerabilities/1)" in out


def test_markdown_render_vuln_cell_fallback_when_no_web_url(sample_record):
    """B4: when web_url is empty, falls back to sanitized GID string."""
    sample_record.vulns[0] = Vulnerability(
        gid="gid://gitlab/Vulnerability/1",
        title="SQLi",
        severity="CRITICAL",
        state="DETECTED",
        report_type="SAST",
        false_positive_flag=False,
        location_file="app/users.rb",
        location_start_line="42",
        primary_cwe="CWE-89",
        scanner_name="Semgrep",
        has_linked_issue=False,
        has_linked_mr=False,
        web_url="",  # no URL
    )
    out = render_markdown(sample_record)
    # Falls back to gid string, no link syntax.
    assert "gid://gitlab/Vulnerability/1" in out


def test_markdown_render_validation_section(sample_record):
    out = render_markdown(sample_record)
    assert "## Validation" in out
    assert "DETECTED" in out
    assert "awaiting fix merge" in out


def test_markdown_render_errors_none_when_no_errors(sample_record):
    out = render_markdown(sample_record)
    assert "## Errors" in out
    assert "(none)" in out


def test_markdown_render_excerpt_is_capped(sample_record):
    """Reasoning excerpt cap is 500 chars + ellipsis marker."""
    record = sample_record
    record.triage[0] = TriageResult(
        vuln_gid="gid://gitlab/Vulnerability/1",
        classification=Classification.TP,
        reasoning_text="x" * 1000,
        ai_session_url="u",
        latency_seconds=1.0,
    )
    out = render_markdown(record)
    # Find the line containing the excerpt and verify it's capped.
    for line in out.splitlines():
        if "**gid://gitlab/Vulnerability/1**:" in line:
            # The excerpt portion after the colon and space.
            excerpt = line.split(": ", 1)[1]
            assert len(excerpt) <= 500 + 3  # +3 for ellipsis
            assert excerpt.endswith("...")
            break
    else:
        raise AssertionError("excerpt line not found in markdown output")


def test_empty_record_renders_cleanly():
    """RunRecord with no vulns / outcomes still produces valid Markdown + JSON."""
    version = GitlabVersion(
        18, 10, 5, "18.10.5", Deployment.DEDICATED, Capabilities(False)
    )
    record = RunRecord(
        run_id="empty-run",
        project_path="g/p",
        version=version,
        vulns=[],
        triage=[],
        decisions=[],
        outcomes=[],
        validations=[],
    )
    md = render_markdown(record)
    assert "# Orchestrator run empty-run" in md
    assert "(no vulns selected this run)" in md
    assert "(none)" in md  # for at least one of issues/errors

    js = render_json(record)
    parsed = json.loads(js)
    assert parsed["vulns"] == []
    assert parsed["validations"] == []


def test_markdown_render_strips_attacker_controlled_link_in_title(sample_record):
    """SPEC §3.6 trust boundary — sanitize_for_markdown handles untrusted vuln.title."""
    record = sample_record
    record.vulns[0] = Vulnerability(
        gid="gid://gitlab/Vulnerability/1",
        title="[click](javascript:alert(1))",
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
        web_url="https://gitlab.com/group/proj/-/security/vulnerabilities/1",
    )
    out = render_markdown(record)
    assert "javascript:" not in out.lower()


# alpha8 RunRecord additions — qa-suggested coverage gaps
def test_markdown_renders_pat_user_identity_in_header(sample_record):
    """alpha8: executor identity surfaces in markdown header when present."""
    sample_record.pat_user_identity = "compliance-officer-jane"
    sample_record.pat_user_id = 42
    sample_record.orchestrator_version = "0.2.0a8"
    out = render_markdown(sample_record)
    assert "**Executor (PAT user):** compliance-officer-jane (id=42)" in out
    assert "**Orchestrator version:** 0.2.0a8" in out


def test_markdown_omits_executor_id_when_none(sample_record):
    """alpha8: pat_user_id=None branch drops the id-suffix cleanly."""
    sample_record.pat_user_identity = "user-without-id"
    sample_record.pat_user_id = None
    out = render_markdown(sample_record)
    assert "**Executor (PAT user):** user-without-id" in out
    assert "id=" not in out


def test_markdown_sanitizes_pat_user_identity_against_injection(sample_record):
    """alpha8 + appsec: a hostile /api/v4/user response must not leak Markdown
    structural injection through pat_user_identity into the run-report header.
    """
    sample_record.pat_user_identity = "evil](javascript:alert(1))"
    sample_record.pat_user_id = 99
    out = render_markdown(sample_record)
    # The literal javascript: scheme must not survive sanitization
    assert "javascript:" not in out.lower()
    # The closing ]( injection attempt should not create a clickable link
    assert "[evil](javascript:" not in out
