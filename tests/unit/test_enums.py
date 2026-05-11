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
    # v0.1.x values (kept as deprecated aliases through M4).
    assert PartitionAction.DISMISS_AS_FP.value == "DISMISS_AS_FP"
    assert PartitionAction.CREATE_ISSUE.value == "CREATE_ISSUE"
    assert PartitionAction.TRIGGER_RESOLVE.value == "TRIGGER_RESOLVE"
    assert PartitionAction.HUMAN_REVIEW.value == "HUMAN_REVIEW"
    # v0.2 M3 — per-vuln state-machine actions.
    assert PartitionAction.DISMISS_VIA_FP_FLAG.value == "DISMISS_VIA_FP_FLAG"
    assert PartitionAction.CONFIRM_AND_REMEDIATE.value == "CONFIRM_AND_REMEDIATE"
    assert PartitionAction.RESOLVE_DETECTED_GONE.value == "RESOLVE_DETECTED_GONE"


def test_resolution_kind_values():
    assert ResolutionKind.DISMISSED.value == "DISMISSED"
    assert ResolutionKind.ISSUE_LINKED.value == "ISSUE_LINKED"
    assert ResolutionKind.MR_CREATED.value == "MR_CREATED"
    assert ResolutionKind.HUMAN_DEFERRED.value == "HUMAN_DEFERRED"
    # v0.2 M3 — terminal-state + permission-denial outcomes.
    assert ResolutionKind.CONFIRMED.value == "CONFIRMED"
    assert ResolutionKind.RESOLVED.value == "RESOLVED"
    assert ResolutionKind.DISMISS_FAILED_PERMISSION.value == "DISMISS_FAILED_PERMISSION"
    assert ResolutionKind.CONFIRM_FAILED_PERMISSION.value == "CONFIRM_FAILED_PERMISSION"
    assert ResolutionKind.RESOLVE_FAILED_PERMISSION.value == "RESOLVE_FAILED_PERMISSION"


def test_pipeline_state_values():
    assert PipelineState.SUCCESS.value == "SUCCESS"
    assert PipelineState.FAILED.value == "FAILED"
    assert PipelineState.PENDING.value == "PENDING"
    assert PipelineState.UNKNOWN.value == "UNKNOWN"
