"""FP-reasoning text parser — V1 fragile fallback.

See SPEC.md §3.7. The parser is explicitly fragile and isolated;
default auto_dismiss=never neutralizes the injection-to-state-change path.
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


@dataclass(frozen=True)
class Confidence:
    classification: Classification
    evidence_text: str
    fragility_warning: str | None


def parse_reasoning(
    reasoning_text: str | None,
    *,
    false_positive_flag: bool,
    markers: list[str],
) -> Confidence:
    """Heuristic V1 classifier. Returns:

    - FP if a high-confidence marker appears AND the vuln record's falsePositive flag is True.
    - TP if reasoning explicitly states the finding is exploitable.
    - UNDETERMINED otherwise.
    """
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
