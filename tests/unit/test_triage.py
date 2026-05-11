"""Unit tests for the v0.2 M3 partition routing.

The v0.1.x `mode in (conservative, aggressive)` ValueError guards and the
file-grouped `CREATE_ISSUE` batch_key test have been removed — both behaviors
are obsolete under the new state machine (see IMPLEMENTATION-PLAN-v0.2.md
§M3 "Regression risk from v0.1.4 carry-over"). New action routing covered
below.
"""
from __future__ import annotations

from dataclasses import dataclass

from gitlab_dap_vuln_orchestrator.config import AutoDismissFP
from gitlab_dap_vuln_orchestrator.domain import Classification, PartitionAction
from gitlab_dap_vuln_orchestrator.domain.confidence import Confidence
from gitlab_dap_vuln_orchestrator.domain.triage import partition


@dataclass
class FakeVuln:
    gid: str
    state: str = "DETECTED"
    location_file: str = "a.rb"
    primary_cwe: str | None = "CWE-89"
    resolved_on_default_branch: bool = False


def _conf(
    c: Classification,
    *,
    confidence_score: float | None = None,
) -> Confidence:
    return Confidence(
        classification=c,
        evidence_text="",
        fragility_warning=None,
        confidence_score=confidence_score,
    )


def _attested(threshold: float = 0.9) -> AutoDismissFP:
    return AutoDismissFP(
        mode="attested",
        attestation_ref="https://example.com/att",
        attested_by="compliance-officer-jane",
        attested_at="2026-05-15T10:00:00Z",
        threshold=threshold,
    )


# ----------------------------------------------------------------------
# FP triage (DETECTED) — mode=never always routes to HUMAN_REVIEW.
# ----------------------------------------------------------------------


def test_fp_with_never_mode_returns_human_review():
    d = partition(
        FakeVuln("g1"),
        _conf(Classification.FP, confidence_score=0.95),
        auto_dismiss_fp=AutoDismissFP(mode="never"),
    )
    assert d.action == PartitionAction.HUMAN_REVIEW


def test_fp_attested_above_threshold_returns_dismiss_via_fp_flag():
    d = partition(
        FakeVuln("g1"),
        _conf(Classification.FP, confidence_score=0.92),
        auto_dismiss_fp=_attested(threshold=0.9),
    )
    assert d.action == PartitionAction.DISMISS_VIA_FP_FLAG
    assert "0.92" in d.reason
    assert "https://example.com/att" in d.reason


def test_fp_attested_below_threshold_returns_human_review():
    d = partition(
        FakeVuln("g1"),
        _conf(Classification.FP, confidence_score=0.85),
        auto_dismiss_fp=_attested(threshold=0.9),
    )
    assert d.action == PartitionAction.HUMAN_REVIEW


def test_fp_attested_no_confidence_score_returns_human_review():
    """No structured confidence_score (regex fallback path) → defer."""
    d = partition(
        FakeVuln("g1"),
        _conf(Classification.FP, confidence_score=None),
        auto_dismiss_fp=_attested(),
    )
    assert d.action == PartitionAction.HUMAN_REVIEW


# ----------------------------------------------------------------------
# TP triage (DETECTED) — routes to CONFIRM_AND_REMEDIATE.
# ----------------------------------------------------------------------


def test_tp_detected_returns_confirm_and_remediate():
    d = partition(
        FakeVuln("g1"),
        _conf(Classification.TP, confidence_score=0.05),
        auto_dismiss_fp=AutoDismissFP(mode="never"),
    )
    assert d.action == PartitionAction.CONFIRM_AND_REMEDIATE


def test_undetermined_returns_human_review():
    d = partition(
        FakeVuln("g1"),
        _conf(Classification.UNDETERMINED),
        auto_dismiss_fp=AutoDismissFP(mode="never"),
    )
    assert d.action == PartitionAction.HUMAN_REVIEW


# ----------------------------------------------------------------------
# Remediate phase — operates on CONFIRMED vulns.
# ----------------------------------------------------------------------


def test_remediate_phase_confirmed_tp_returns_confirm_and_remediate():
    d = partition(
        FakeVuln("g1", state="CONFIRMED"),
        _conf(Classification.TP),
        auto_dismiss_fp=AutoDismissFP(mode="never"),
        phase="remediate",
    )
    assert d.action == PartitionAction.CONFIRM_AND_REMEDIATE


def test_remediate_phase_detected_vuln_skipped():
    """phase=remediate doesn't operate on DETECTED; routes to HUMAN_REVIEW."""
    d = partition(
        FakeVuln("g1", state="DETECTED"),
        _conf(Classification.TP),
        auto_dismiss_fp=AutoDismissFP(mode="never"),
        phase="remediate",
    )
    assert d.action == PartitionAction.HUMAN_REVIEW


# ----------------------------------------------------------------------
# Resolve phase — operates on CONFIRMED + resolvedOnDefaultBranch.
# ----------------------------------------------------------------------


def test_resolve_phase_confirmed_resolved_on_default_branch():
    d = partition(
        FakeVuln("g1", state="CONFIRMED", resolved_on_default_branch=True),
        _conf(Classification.TP),
        auto_dismiss_fp=AutoDismissFP(mode="never"),
        phase="resolve",
    )
    assert d.action == PartitionAction.RESOLVE_DETECTED_GONE


def test_resolve_phase_confirmed_but_not_resolved_skipped():
    d = partition(
        FakeVuln("g1", state="CONFIRMED", resolved_on_default_branch=False),
        _conf(Classification.TP),
        auto_dismiss_fp=AutoDismissFP(mode="never"),
        phase="resolve",
    )
    assert d.action == PartitionAction.HUMAN_REVIEW


def test_resolve_phase_detected_vuln_skipped():
    d = partition(
        FakeVuln("g1", state="DETECTED"),
        _conf(Classification.TP),
        auto_dismiss_fp=AutoDismissFP(mode="never"),
        phase="resolve",
    )
    assert d.action == PartitionAction.HUMAN_REVIEW


# ----------------------------------------------------------------------
# `all` phase covers the union of the three sub-phases.
# ----------------------------------------------------------------------


def test_all_phase_resolves_takes_precedence_over_classification():
    """A CONFIRMED + resolved-on-default-branch vuln is RESOLVE_DETECTED_GONE
    regardless of classification, because the AI verdict no longer matters."""
    d = partition(
        FakeVuln("g1", state="CONFIRMED", resolved_on_default_branch=True),
        _conf(Classification.UNDETERMINED),
        auto_dismiss_fp=AutoDismissFP(mode="never"),
        phase="all",
    )
    assert d.action == PartitionAction.RESOLVE_DETECTED_GONE


def test_all_phase_detected_fp_attested_dismisses():
    d = partition(
        FakeVuln("g1", state="DETECTED"),
        _conf(Classification.FP, confidence_score=0.95),
        auto_dismiss_fp=_attested(threshold=0.9),
        phase="all",
    )
    assert d.action == PartitionAction.DISMISS_VIA_FP_FLAG
