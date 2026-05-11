"""FP classification — prefers DAP's structured `flag.status` over text regex.

See SPEC.md §3.7. The flag.status path (added in v0.1.4) is authoritative:
DAP itself emits `DETECTED_AS_FP` / `DETECTED_AS_NOT_FP` on
`Vulnerability.latestFlag.status` alongside `confidenceScore`. The regex
fallback below remains for the case where status is missing (timed-out
poll, unknown DAP version), but it is explicitly fragile and only fires
when no structured signal is available.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import Classification

DEFAULT_MARKERS: list[str] = [
    "false positive with high confidence",
    "no exploitable path",
    "input is sanitized",
]

_TP_PHRASES = [
    r"\bexploitable\b",
    r"flows directly",
    r"unsanitized",
    r"\bvulnerable\b",
]

# DAP emits these on Vulnerability.latestFlag.status. Source-verified against
# the GraphQL schema. Treat unknown statuses as UNDETERMINED so we don't
# create issues on misunderstood signals.
_STATUS_FP = "DETECTED_AS_FP"
_STATUS_NOT_FP = "DETECTED_AS_NOT_FP"


@dataclass(frozen=True)
class Confidence:
    classification: Classification
    evidence_text: str
    fragility_warning: str | None
    # v0.2 M3: the numeric DAP confidence score (0..1) when the structured
    # `flag.status` path was taken. None when the regex fallback fired or
    # when DAP never wrote a flag. Partition logic uses this to gate
    # `DISMISS_VIA_FP_FLAG` against `auto_dismiss_fp.threshold`.
    confidence_score: float | None = None


def parse_reasoning(
    reasoning_text: str | None,
    *,
    false_positive_flag: bool,
    markers: list[str],
    flag_status: str = "",
    flag_confidence_score: float | None = None,
) -> Confidence:
    """Classify a triage result.

    Preference order:
    1. `flag_status == "DETECTED_AS_FP"`  → FP   (authoritative from DAP)
    2. `flag_status == "DETECTED_AS_NOT_FP"` → TP (authoritative from DAP)
    3. Regex fallback over reasoning_text (legacy V1 heuristic — fragile).

    Why prefer status: live testing on fixture-instance 2026-05-10 showed the
    regex fallback misclassified 4/6 FP vulns as TP because the DAP
    description text contains "exploitable" in negation contexts
    ("practical exploitability is severely limited"). The structured
    `latestFlag.status` field is unambiguous.

    `flag_status` and `flag_confidence_score` default to empty/None so
    callers from older test fixtures (no structured signal in mocked
    response) still hit the regex fallback path.
    """
    if flag_status == _STATUS_FP:
        return Confidence(
            classification=Classification.FP,
            evidence_text=f"latestFlag.status={flag_status} confidence={flag_confidence_score}",
            fragility_warning=None,
            confidence_score=flag_confidence_score,
        )
    if flag_status == _STATUS_NOT_FP:
        return Confidence(
            classification=Classification.TP,
            evidence_text=f"latestFlag.status={flag_status} confidence={flag_confidence_score}",
            fragility_warning=None,
            confidence_score=flag_confidence_score,
        )

    # Fallback: regex over reasoning_text. SPEC §3.7 fragility applies.
    text = (reasoning_text or "").lower()
    for marker in markers:
        if marker.lower() in text and false_positive_flag:
            return Confidence(
                classification=Classification.FP,
                evidence_text=marker,
                fragility_warning="V1 heuristic; LLM-injectable. See SPEC.md §3.7.",
            )
    for phrase in _TP_PHRASES:
        if re.search(phrase, text):
            return Confidence(
                classification=Classification.TP,
                evidence_text=phrase,
                fragility_warning="V1 heuristic; LLM-injectable. See SPEC.md §3.7.",
            )
    return Confidence(
        classification=Classification.UNDETERMINED,
        evidence_text="",
        fragility_warning="V1 heuristic; LLM-injectable. See SPEC.md §3.7.",
    )
