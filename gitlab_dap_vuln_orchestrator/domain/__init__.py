"""Domain enums and types. Pure; no I/O."""
from __future__ import annotations

from enum import Enum


class Classification(str, Enum):
    FP = "FP"
    TP = "TP"
    UNDETERMINED = "UNDETERMINED"


class PartitionAction(str, Enum):
    DISMISS_AS_FP = "DISMISS_AS_FP"
    CREATE_ISSUE = "CREATE_ISSUE"
    TRIGGER_RESOLVE = "TRIGGER_RESOLVE"
    HUMAN_REVIEW = "HUMAN_REVIEW"


class ResolutionKind(str, Enum):
    DISMISSED = "DISMISSED"
    ISSUE_LINKED = "ISSUE_LINKED"
    MR_CREATED = "MR_CREATED"
    HUMAN_DEFERRED = "HUMAN_DEFERRED"


class PipelineState(str, Enum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    PENDING = "PENDING"
    UNKNOWN = "UNKNOWN"


__all__ = ["Classification", "PartitionAction", "ResolutionKind", "PipelineState"]
