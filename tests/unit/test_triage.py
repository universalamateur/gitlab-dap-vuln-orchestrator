from __future__ import annotations

from dataclasses import dataclass

import pytest

from gitlab_dap_vuln_orchestrator.domain import Classification, PartitionAction
from gitlab_dap_vuln_orchestrator.domain.confidence import Confidence
from gitlab_dap_vuln_orchestrator.domain.triage import partition


@dataclass
class FakeVuln:
    gid: str
    location_file: str = "a.rb"
    primary_cwe: str | None = "CWE-89"


def _conf(c: Classification) -> Confidence:
    return Confidence(classification=c, evidence_text="", fragility_warning="V1")


def test_fp_with_never_mode_returns_human_review():
    decision = partition(FakeVuln("g1"), _conf(Classification.FP), mode="never", supports_v2=False)
    assert decision.action == PartitionAction.HUMAN_REVIEW


def test_conservative_mode_raises_value_error():
    """A3 defensive guard: conservative mode is blocked in v0.1.x — raises ValueError."""
    with pytest.raises(ValueError, match="v0.1.x supports auto_dismiss=never only"):
        partition(FakeVuln("g1"), _conf(Classification.FP), mode="conservative", supports_v2=False)


def test_aggressive_mode_raises_value_error():
    """A3 defensive guard: aggressive mode is blocked in v0.1.x — raises ValueError."""
    with pytest.raises(ValueError, match="v0.1.x supports auto_dismiss=never only"):
        partition(FakeVuln("g1"), _conf(Classification.FP), mode="aggressive", supports_v2=False)


def test_tp_v1_returns_create_issue_keyed_by_file():
    decision = partition(
        FakeVuln("g1", location_file="x.rb"),
        _conf(Classification.TP),
        mode="never",
        supports_v2=False,
    )
    assert decision.action == PartitionAction.CREATE_ISSUE
    assert decision.batch_key == "x.rb"


def test_tp_v2_returns_trigger_resolve():
    decision = partition(FakeVuln("g1"), _conf(Classification.TP), mode="never", supports_v2=True)
    assert decision.action == PartitionAction.TRIGGER_RESOLVE


def test_undetermined_returns_human_review():
    decision = partition(
        FakeVuln("g1"),
        _conf(Classification.UNDETERMINED),
        mode="never",
        supports_v2=False,
    )
    assert decision.action == PartitionAction.HUMAN_REVIEW
