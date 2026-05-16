"""Unit tests for domain Enums."""
from __future__ import annotations

from gitlab_dap_vuln_orchestrator.domain import (
    Classification,
    PartitionAction,
    PipelineState,
    ResolutionKind,
)


def test_classification_values():
    assert Classification.FP.value == "FP"
    assert Classification.TP.value == "TP"
    assert Classification.UNDETERMINED.value == "UNDETERMINED"


def test_partition_action_values():
    assert PartitionAction.HUMAN_REVIEW.value == "HUMAN_REVIEW"
    assert PartitionAction.DISMISS_VIA_FP_FLAG.value == "DISMISS_VIA_FP_FLAG"
    assert PartitionAction.CONFIRM_AND_REMEDIATE.value == "CONFIRM_AND_REMEDIATE"
    assert PartitionAction.RESOLVE_DETECTED_GONE.value == "RESOLVE_DETECTED_GONE"


def test_resolution_kind_values():
    assert ResolutionKind.DISMISSED.value == "DISMISSED"
    assert ResolutionKind.ISSUE_LINKED.value == "ISSUE_LINKED"
    assert ResolutionKind.HUMAN_DEFERRED.value == "HUMAN_DEFERRED"
    assert ResolutionKind.CONFIRMED.value == "CONFIRMED"
    assert ResolutionKind.RESOLVED.value == "RESOLVED"
    assert ResolutionKind.DISMISS_FAILED_PERMISSION.value == "DISMISS_FAILED_PERMISSION"
    assert ResolutionKind.CONFIRM_FAILED_PERMISSION.value == "CONFIRM_FAILED_PERMISSION"
    assert ResolutionKind.RESOLVE_FAILED_PERMISSION.value == "RESOLVE_FAILED_PERMISSION"
    assert ResolutionKind.DISMISS_FAILED_UNKNOWN.value == "DISMISS_FAILED_UNKNOWN"
    assert ResolutionKind.CONFIRM_FAILED_UNKNOWN.value == "CONFIRM_FAILED_UNKNOWN"
    assert ResolutionKind.RESOLVE_FAILED_UNKNOWN.value == "RESOLVE_FAILED_UNKNOWN"


def test_pipeline_state_values():
    assert PipelineState.SUCCESS.value == "SUCCESS"
    assert PipelineState.FAILED.value == "FAILED"
    assert PipelineState.PENDING.value == "PENDING"
    assert PipelineState.UNKNOWN.value == "UNKNOWN"
