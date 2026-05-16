"""Domain enums and types. Pure; no I/O."""
from __future__ import annotations

from enum import Enum


class Classification(str, Enum):
    FP = "FP"
    TP = "TP"
    UNDETERMINED = "UNDETERMINED"


class PartitionAction(str, Enum):
    """The four partition actions of the v0.2 state machine.

    v0.1.x file-grouped actions (`DISMISS_AS_FP`, `CREATE_ISSUE`,
    `TRIGGER_RESOLVE`) were dropped in v0.2.0-alpha2 (M4) once the
    one-issue-per-vuln model landed and the legacy `_resolve_legacy_actions`
    branch was removed (V0.2-PUNCHLIST §23).
    """

    HUMAN_REVIEW = "HUMAN_REVIEW"
    DISMISS_VIA_FP_FLAG = "DISMISS_VIA_FP_FLAG"
    CONFIRM_AND_REMEDIATE = "CONFIRM_AND_REMEDIATE"
    RESOLVE_DETECTED_GONE = "RESOLVE_DETECTED_GONE"


class ResolutionKind(str, Enum):
    """The terminal outcomes the resolve stage records per vuln.

    `MR_CREATED` was dropped in v0.2.0-alpha2 (M4) — the v0.1.x V2 path that
    produced it (`TRIGGER_RESOLVE` → MR auto-fire) is gone. M5+ may re-add
    a similar outcome once `resolve_sast_vulnerability/v1` auto-fire detection
    ships.
    """

    DISMISSED = "DISMISSED"
    ISSUE_LINKED = "ISSUE_LINKED"
    HUMAN_DEFERRED = "HUMAN_DEFERRED"
    CONFIRMED = "CONFIRMED"
    RESOLVED = "RESOLVED"
    # v0.2 M4 reviewer-peer-dev BLOCKER #2: distinct outcome for the case
    # where vulnerabilityConfirm succeeded but issue creation failed. The vuln
    # IS in CONFIRMED state on the server, so a re-run won't re-trigger
    # CONFIRM_AND_REMEDIATE under current partition rules. Surfacing the gap
    # explicitly lets the operator know an issue still needs to be created
    # manually (or via a follow-up re-attempt rule landed in M4.x).
    ISSUE_CREATE_FAILED = "ISSUE_CREATE_FAILED"
    # Permission-denial outcomes. Surface in run-report so the operator sees
    # the gap (Developer-role PAT cannot call state mutations per
    # DAP-AUTH-CONSTRAINTS.md §3.8.1); route to next run.
    DISMISS_FAILED_PERMISSION = "DISMISS_FAILED_PERMISSION"
    CONFIRM_FAILED_PERMISSION = "CONFIRM_FAILED_PERMISSION"
    RESOLVE_FAILED_PERMISSION = "RESOLVE_FAILED_PERMISSION"
    # Non-permission failure outcomes. Surface a distinct outcome for any
    # GraphQL/REST error that is NOT permission-shape — network glitch,
    # timeout, schema drift, 5xx, unrelated server-side error — so the
    # run-report distinguishes "denied by policy" from "transient/unknown
    # failure." Reviewer-QA + Reviewer-Agent M4 BLOCKER (2026-05-16):
    # the alpha3 E6 hotfix had a degenerate ternary that mis-classified
    # every RuntimeError as *_FAILED_PERMISSION. Fixed in alpha4.
    DISMISS_FAILED_UNKNOWN = "DISMISS_FAILED_UNKNOWN"
    CONFIRM_FAILED_UNKNOWN = "CONFIRM_FAILED_UNKNOWN"
    RESOLVE_FAILED_UNKNOWN = "RESOLVE_FAILED_UNKNOWN"


class PipelineState(str, Enum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    PENDING = "PENDING"
    UNKNOWN = "UNKNOWN"


__all__ = ["Classification", "PartitionAction", "ResolutionKind", "PipelineState"]
