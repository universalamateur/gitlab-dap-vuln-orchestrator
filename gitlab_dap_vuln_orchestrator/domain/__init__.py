"""Domain enums and types. Pure; no I/O."""
from __future__ import annotations

from enum import Enum


class Classification(str, Enum):
    FP = "FP"
    TP = "TP"
    UNDETERMINED = "UNDETERMINED"


class PartitionAction(str, Enum):
    # v0.1.x actions — kept for backward compat with existing v0.1.4
    # carry-over partition logic. v0.2 M3 adds the per-vuln variants
    # below; tests touching the deprecated names continue to pass until
    # M4 (which lands the one-issue-per-vuln model and obsoletes
    # CREATE_ISSUE's file-grouped batch_key).
    DISMISS_AS_FP = "DISMISS_AS_FP"
    CREATE_ISSUE = "CREATE_ISSUE"
    TRIGGER_RESOLVE = "TRIGGER_RESOLVE"
    HUMAN_REVIEW = "HUMAN_REVIEW"
    # v0.2 M3 — per-vuln state-machine actions. Map to the matching
    # GraphQL mutation in `orchestrator.py::resolve`.
    DISMISS_VIA_FP_FLAG = "DISMISS_VIA_FP_FLAG"
    CONFIRM_AND_REMEDIATE = "CONFIRM_AND_REMEDIATE"
    RESOLVE_DETECTED_GONE = "RESOLVE_DETECTED_GONE"


class ResolutionKind(str, Enum):
    DISMISSED = "DISMISSED"
    ISSUE_LINKED = "ISSUE_LINKED"
    MR_CREATED = "MR_CREATED"
    HUMAN_DEFERRED = "HUMAN_DEFERRED"
    # v0.2 M3 — terminal-state outcomes from the new mutations.
    CONFIRMED = "CONFIRMED"
    RESOLVED = "RESOLVED"
    # v0.2 M3 — permission-denial outcomes. Surface in run-report so the
    # operator sees the gap (Developer-role PAT cannot call state mutations
    # per DAP-AUTH-CONSTRAINTS.md §3.8.1); route to next run.
    DISMISS_FAILED_PERMISSION = "DISMISS_FAILED_PERMISSION"
    CONFIRM_FAILED_PERMISSION = "CONFIRM_FAILED_PERMISSION"
    RESOLVE_FAILED_PERMISSION = "RESOLVE_FAILED_PERMISSION"


class PipelineState(str, Enum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    PENDING = "PENDING"
    UNKNOWN = "UNKNOWN"


__all__ = ["Classification", "PartitionAction", "ResolutionKind", "PipelineState"]
