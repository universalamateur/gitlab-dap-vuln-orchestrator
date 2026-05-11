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


# ----------------------------------------------------------------------
# v0.1.4: structured flag.status preferred over regex
# ----------------------------------------------------------------------


def test_flag_status_fp_overrides_regex_match():
    """`latestFlag.status='DETECTED_AS_FP'` takes precedence over a regex
    match like '\\bexploitable\\b' appearing in a negation context.

    Anchored to the live 2026-05-10 finding on fixture-instance where DAP
    reasoning text containing "practical exploitability is severely
    limited" caused the regex fallback to mis-classify FPs as TPs.
    """
    c = parse_reasoning(
        "the practical exploitability is severely limited because the input is in a temp dir",
        false_positive_flag=True,
        markers=DEFAULT_MARKERS,
        flag_status="DETECTED_AS_FP",
        flag_confidence_score=0.92,
    )
    assert c.classification == Classification.FP
    assert "DETECTED_AS_FP" in c.evidence_text
    assert c.fragility_warning is None  # structured signal — not fragile


def test_flag_status_not_fp_returns_tp_even_when_text_says_safe():
    c = parse_reasoning(
        "this looks like a false positive with high confidence",
        false_positive_flag=False,
        markers=DEFAULT_MARKERS,
        flag_status="DETECTED_AS_NOT_FP",
        flag_confidence_score=0.05,
    )
    assert c.classification == Classification.TP
    assert "DETECTED_AS_NOT_FP" in c.evidence_text
    assert c.fragility_warning is None


def test_unknown_flag_status_falls_back_to_regex():
    """Unknown / empty status drops to the legacy regex fallback so
    older DAP responses still classify."""
    c = parse_reasoning(
        "the input flows directly into eval()",
        false_positive_flag=False,
        markers=DEFAULT_MARKERS,
        flag_status="",
        flag_confidence_score=None,
    )
    assert c.classification == Classification.TP
    # Fallback path → fragility warning attached.
    assert c.fragility_warning is not None
