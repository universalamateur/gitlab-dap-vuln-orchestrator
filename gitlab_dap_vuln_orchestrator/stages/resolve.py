"""Stage 4: RESOLVE — execute the state-mutation surface per partition action.

v0.2 M3 ships the per-vuln state-machine paths (`DISMISS_VIA_FP_FLAG` /
`CONFIRM_AND_REMEDIATE` / `RESOLVE_DETECTED_GONE`). The v0.1.x legacy
file-grouped branches (`DISMISS_AS_FP` / `CREATE_ISSUE` / `TRIGGER_RESOLVE`)
remain handled for backward compat with tests that manually construct those
decisions; partition() no longer emits them. Final prune lands with M4
per V0.2-PUNCHLIST §23.
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from .. import __version__
from ..api.mutations import (
    CONFIRM_VULN,
    CREATE_ISSUE_FROM_VULNS,
    DISMISS_VULN_FP,
    DISMISS_VULNS_BULK,
    RESOLVE_VULN,
)
from ..domain import PartitionAction, ResolutionKind
from ..domain.audit import AuditAction, format_mutation_comment
from ..domain.sanitize import sanitize_for_markdown, sanitize_title
from ..domain.triage import PartitionDecision
from ..domain.vulnerability import Vulnerability

if TYPE_CHECKING:
    from ..orchestrator import Orchestrator, ResolutionOutcome, TriageResult

LOG = logging.getLogger(__name__)

_BULK_LIMIT = 100


def _chunked(seq: list, n: int):
    """Yield successive ``n``-sized chunks from ``seq``."""
    for i in range(0, len(seq), n):
        yield seq[i : i + n]


def _is_permission_error(errors: list) -> bool:
    """Detect the GraphQL permission-denied shape for v0.2 M3 mutations.

    Per E6 in `docs/dap-claim-experiments.md`: GitLab returns an error of
    shape `{"message": "...don't have permission to perform this action"}`
    when the PAT user lacks `:admin_vulnerability`.
    """
    for err in errors or []:
        message = str(err.get("message") or "") if isinstance(err, dict) else str(err)
        if "don't have permission" in message:
            return True
    return False


def resolve(
    orch: Orchestrator,
    vulns: list[Vulnerability],
    decisions: list[PartitionDecision],
    triage_results: list[TriageResult],
    *,
    project_id: int,
    run_id: str,
) -> list[ResolutionOutcome]:
    """Stage 4: RESOLVE — execute mutations per `PartitionAction`."""
    from ..orchestrator import ResolutionOutcome  # lazy import for cycle break

    outcomes: list[ResolutionOutcome] = []
    reasoning_by_gid = {tr.vuln_gid: tr.reasoning_text for tr in triage_results}
    flag_score_by_gid = {tr.vuln_gid: tr.flag_confidence_score for tr in triage_results}

    # v0.1.x legacy paths — partition() no longer emits these, but tests
    # construct PartitionDecision objects directly. Removed per V0.2-PUNCHLIST
    # §23 when M4 lands the one-issue-per-vuln replacement.
    outcomes.extend(_resolve_legacy_actions(
        orch=orch,
        decisions=decisions,
        reasoning_by_gid=reasoning_by_gid,
        project_id=project_id,
        run_id=run_id,
        outcome_cls=ResolutionOutcome,
    ))

    # v0.2 M3 — per-vuln state-transition mutations.
    for d in decisions:
        if d.action == PartitionAction.DISMISS_VIA_FP_FLAG:
            outcomes.append(
                _mutate_state(
                    orch=orch,
                    d=d,
                    mutation=DISMISS_VULN_FP,
                    action_label=AuditAction.FP_DISMISS,
                    success_kind=ResolutionKind.DISMISSED,
                    failure_kind=ResolutionKind.DISMISS_FAILED_PERMISSION,
                    run_id=run_id,
                    attestation_ref=orch.ctx.auto_dismiss_fp.attestation_ref,
                    rationale=(reasoning_by_gid.get(d.vuln_gid, "") + " " + d.reason),
                    result_key="vulnerabilityDismiss",
                    confidence_score=flag_score_by_gid.get(d.vuln_gid),
                    outcome_cls=ResolutionOutcome,
                )
            )
        elif d.action == PartitionAction.CONFIRM_AND_REMEDIATE:
            # M3 ships the confirm half; M4 will follow up with issue +
            # developer-flow. The outcome is CONFIRMED rather than
            # ISSUE_LINKED so the run-report cleanly shows "M3 work done,
            # M4 remediation pending" until M4 lands.
            outcomes.append(
                _mutate_state(
                    orch=orch,
                    d=d,
                    mutation=CONFIRM_VULN,
                    action_label=AuditAction.CONFIRM,
                    success_kind=ResolutionKind.CONFIRMED,
                    failure_kind=ResolutionKind.CONFIRM_FAILED_PERMISSION,
                    run_id=run_id,
                    attestation_ref=None,  # CONFIRM does not require attestation
                    rationale=d.reason,
                    result_key="vulnerabilityConfirm",
                    outcome_cls=ResolutionOutcome,
                )
            )
        elif d.action == PartitionAction.RESOLVE_DETECTED_GONE:
            outcomes.append(
                _mutate_state(
                    orch=orch,
                    d=d,
                    mutation=RESOLVE_VULN,
                    action_label=AuditAction.RESOLVE,
                    success_kind=ResolutionKind.RESOLVED,
                    failure_kind=ResolutionKind.RESOLVE_FAILED_PERMISSION,
                    run_id=run_id,
                    attestation_ref=None,
                    rationale=d.reason,
                    result_key="vulnerabilityResolve",
                    outcome_cls=ResolutionOutcome,
                )
            )

    # HUMAN_REVIEW gets recorded.
    for d in decisions:
        if d.action == PartitionAction.HUMAN_REVIEW:
            outcomes.append(
                ResolutionOutcome(d.vuln_gid, ResolutionKind.HUMAN_DEFERRED, None)
            )

    return outcomes


def _resolve_legacy_actions(
    *,
    orch: Orchestrator,
    decisions: list[PartitionDecision],
    reasoning_by_gid: dict[str, str],
    project_id: int,
    run_id: str,
    outcome_cls: type,
) -> list:
    """Legacy v0.1.x DISMISS_AS_FP / CREATE_ISSUE / TRIGGER_RESOLVE handlers.

    These are no longer emitted by `partition()` since the v0.2 M3 state
    machine landed. They remain executable for backward compat with tests
    that manually construct decisions of these legacy actions. The whole
    branch is removed once M4 ships the one-issue-per-vuln replacement
    (V0.2-PUNCHLIST §23).
    """
    outcomes: list = []
    dismiss_ids = [d.vuln_gid for d in decisions if d.action == PartitionAction.DISMISS_AS_FP]
    issue_buckets: dict[str, list[str]] = {}
    for d in decisions:
        if d.action == PartitionAction.CREATE_ISSUE:
            issue_buckets.setdefault(d.batch_key or "__unspecified__", []).append(d.vuln_gid)

    for chunk in _chunked(dismiss_ids, _BULK_LIMIT):
        excerpt_raw = reasoning_by_gid.get(chunk[0], "") if chunk else ""
        excerpt = sanitize_for_markdown(excerpt_raw, max_len=2000)
        comment = f"Triaged by gitlab-dap-vuln-orchestrator {run_id}: {excerpt}"
        data = orch.ctx.client.graphql(
            DISMISS_VULNS_BULK,
            {"ids": chunk, "reason": "FALSE_POSITIVE", "comment": comment},
        )
        errs = ((data or {}).get("vulnerabilitiesDismiss") or {}).get("errors") or []
        err_msg = "; ".join(errs) or None
        for gid in chunk:
            outcomes.append(
                outcome_cls(gid, ResolutionKind.DISMISSED, None, err_msg)
            )

    gql_project_id = f"gid://gitlab/Project/{project_id}"
    for _file, ids in issue_buckets.items():
        chunks = list(_chunked(ids, _BULK_LIMIT))
        n = len(chunks)
        for i, chunk in enumerate(chunks, start=1):
            data = orch.ctx.client.graphql(
                CREATE_ISSUE_FROM_VULNS,
                {"projectId": gql_project_id, "ids": chunk},
            )
            payload = (data or {}).get("vulnerabilitiesCreateIssue") or {}
            issue = payload.get("issue") or {}
            url = issue.get("webUrl")
            errs = payload.get("errors") or []
            err_msg = "; ".join(errs) or None
            if n > 1 and issue.get("iid") and not err_msg:
                _suffix_issue_title(
                    orch=orch,
                    project_id=project_id,
                    issue_iid=int(issue["iid"]),
                    original_title=issue.get("title") or "",
                    suffix=f"({i} of {n})",
                )
            for gid in chunk:
                outcomes.append(
                    outcome_cls(gid, ResolutionKind.ISSUE_LINKED, url, err_msg)
                )

    for d in decisions:
        if d.action == PartitionAction.TRIGGER_RESOLVE:
            LOG.warning(
                "TRIGGER_RESOLVE on %s: V2 path not active in v0.2; "
                "emitting HUMAN_DEFERRED for vuln %s",
                orch.ctx.version.raw,
                d.vuln_gid,
            )
            outcomes.append(
                outcome_cls(d.vuln_gid, ResolutionKind.HUMAN_DEFERRED, None)
            )
    return outcomes


def _suffix_issue_title(
    *,
    orch: Orchestrator,
    project_id: int,
    issue_iid: int,
    original_title: str,
    suffix: str,
) -> None:
    """E5: append `(k of N)` suffix to a chunked issue title via REST."""
    path = f"/api/v4/projects/{project_id}/issues/{issue_iid}"
    new_title = f"{sanitize_title(original_title, max_len=200)} {suffix}".strip()
    try:
        resp = orch.ctx.client.rest_put(path, json={"title": new_title})
    except Exception as exc:
        LOG.warning("Issue title suffix failed for !%d: %s", issue_iid, exc)
        return
    if resp.status_code >= 400:
        LOG.warning("Issue title suffix HTTP %d for !%d", resp.status_code, issue_iid)


def _mutate_state(
    *,
    orch: Orchestrator,
    d: PartitionDecision,
    mutation: str,
    action_label: AuditAction,
    success_kind: ResolutionKind,
    failure_kind: ResolutionKind,
    run_id: str,
    attestation_ref: str | None,
    rationale: str,
    result_key: str,
    outcome_cls: type,
    confidence_score: float | None = None,
):
    """Run one per-vuln state-transition mutation with the 5-field audit
    comment, emit structured LOG.info/error, and translate the response into a
    `ResolutionOutcome`. See `docs/dap-fp-flow-behavior.md` §10.1.
    """
    from ..orchestrator import ResolutionOutcome  # lazy import for cycle break

    comment = format_mutation_comment(
        action=action_label,
        run_id=run_id,
        orchestrator_version=__version__,
        attestation=attestation_ref,
        rationale=rationale,
        confidence_score=confidence_score,
    )
    data = orch.ctx.client.graphql(mutation, {"id": d.vuln_gid, "comment": comment})
    payload = (data or {}).get(result_key) or {}
    errs = payload.get("errors") or []
    vuln_payload = payload.get("vulnerability")
    log_extra = {
        "vuln_gid": d.vuln_gid,
        "action": action_label.value,
        "run_id": run_id,
    }

    if errs or vuln_payload is None:
        err_msg = "; ".join(str(e) for e in errs) or "mutation returned null"
        permission_denied = _is_permission_error(errs)
        LOG.error(
            "state_mutation failed: vuln=%s action=%s run_id=%s "
            "permission_denied=%s error=%s",
            d.vuln_gid,
            action_label.value,
            run_id,
            permission_denied,
            err_msg,
            extra=log_extra | {
                "permission_denied": permission_denied,
                "error": err_msg,
                "outcome": failure_kind.value,
            },
        )
        return ResolutionOutcome(d.vuln_gid, failure_kind, None, err_msg)
    LOG.info(
        "state_mutation: vuln=%s action=%s run_id=%s outcome=%s",
        d.vuln_gid,
        action_label.value,
        run_id,
        success_kind.value,
        extra=log_extra | {"outcome": success_kind.value},
    )
    return ResolutionOutcome(d.vuln_gid, success_kind, None, None)
