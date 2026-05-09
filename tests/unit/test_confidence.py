from __future__ import annotations

from gitlab_dap_vuln_orchestrator.domain import Classification
from gitlab_dap_vuln_orchestrator.domain.confidence import (
    DEFAULT_MARKERS,
    Confidence,
    parse_reasoning,
)


def test_no_reasoning_returns_undetermined():
    c = parse_reasoning("", false_positive_flag=False, markers=DEFAULT_MARKERS)
    assert isinstance(c, Confidence)
    assert c.classification == Classification.UNDETERMINED


def test_high_confidence_marker_with_fp_flag_returns_fp():
    c = parse_reasoning(
        "After analysis, this is a false positive with high confidence — sanitization in place.",
        false_positive_flag=True,
        markers=DEFAULT_MARKERS,
    )
    assert c.classification == Classification.FP
    assert "false positive with high confidence" in c.evidence_text.lower()


def test_marker_without_fp_flag_returns_undetermined():
    c = parse_reasoning(
        "This is a false positive with high confidence",
        false_positive_flag=False,
        markers=DEFAULT_MARKERS,
    )
    assert c.classification == Classification.UNDETERMINED


def test_explicit_tp_phrase_returns_tp():
    c = parse_reasoning(
        "The finding is exploitable: the user-controlled input flows directly into eval().",
        false_positive_flag=False,
        markers=DEFAULT_MARKERS,
    )
    assert c.classification == Classification.TP


def test_fragility_warning_always_set_in_v1():
    c = parse_reasoning("anything", false_positive_flag=False, markers=DEFAULT_MARKERS)
    assert c.fragility_warning is not None
