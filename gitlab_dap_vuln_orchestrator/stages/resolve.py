"""Stage 4: RESOLVE — execute the per-vuln state-transition mutations + (M4)
one-issue-per-vuln creation for CONFIRM_AND_REMEDIATE.

v0.2 M3 shipped the per-vuln state-machine paths (`DISMISS_VIA_FP_FLAG` /
`CONFIRM_AND_REMEDIATE` / `RESOLVE_DETECTED_GONE`). v0.2 M4 extends
`CONFIRM_AND_REMEDIATE`: after `vulnerabilityConfirm` succeeds, the
orchestrator renders the UI-shape issue body (per
`docs/dap-fp-flow-behavior.md` §7 trace), creates the issue via REST `POST
/api/v4/projects/:id/issues`, and links the vuln↔issue via GraphQL
`vulnerabilityIssueLinkCreate`. The v0.1.x file-grouped legacy branches
(`DISMISS_AS_FP` / `CREATE_ISSUE` / `TRIGGER_RESOLVE`) are removed in this
milestone per V0.2-PUNCHLIST §23.

`developer/v1` workflow trigger is NOT wired in this M4 cut — it remains
gated on E10/E11 live verification on `fixture-instance` (18.10.5). When that
lands, the resolve stage gains a `WorkflowTrigger.trigger_developer_v1`
call after the link succeeds.
"""
from __future__ import annotations

import datetime
import logging
from typing import TYPE_CHECKING

from .. import __version__
from ..api.issues import IssueAPI
from ..api.mutations import (
    CONFIRM_VULN,
    DISMISS_VULN_FP,
    RESOLVE_VULN,
)
from ..domain import PartitionAction, ResolutionKind
from ..domain.audit import AuditAction, format_mutation_comment
from ..domain.triage import PartitionDecision
from ..domain.vulnerability import Vulnerability
from ..reporting.issue_body_template import render_issue_body, render_issue_title

if TYPE_CHECKING:
    from ..orchestrator import Orchestrator, ResolutionOutcome, TriageResult

LOG = logging.getLogger(__name__)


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
    vuln_by_gid = {v.gid: v for v in vulns}

    issues = IssueAPI(client=orch.ctx.client)
    if orch.ctx.dry_run:
        LOG.warning(
            "dry_run=True: all state-mutating calls (DAP trigger, "
            "vulnerabilityConfirm/Dismiss/Resolve, REST issue create, "
            "vulnerabilityIssueLinkCreate) will be SKIPPED. Outcomes are "
            "synthetic for run-report purposes only."
        )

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
                    unknown_failure_kind=ResolutionKind.DISMISS_FAILED_UNKNOWN,
                    run_id=run_id,
                    attestation_ref=orch.ctx.auto_dismiss_fp.attestation_ref,
                    rationale=(reasoning_by_gid.get(d.vuln_gid, "") + " " + d.reason),
                    result_key="vulnerabilityDismiss",
                    confidence_score=flag_score_by_gid.get(d.vuln_gid),
                    outcome_cls=ResolutionOutcome,
                )
            )
        elif d.action == PartitionAction.CONFIRM_AND_REMEDIATE:
            # v0.2.0-rc1.post2: concat the DAP reasoning text into the audit
            # rationale (mirror of the DISMISS branch at line 97). Before
            # post2, the CONFIRM path passed only `d.reason` (the partition-
            # stage label "TP from DAP flow; confirm + remediate (M4 attaches
            # issue)"), discarding the LLM's actual reasoning_text — the
            # audit-comment caught by the rc1 integration check on the test finding cited
            # only the hardcoded fallback. Agent-systems reviewer flagged
            # this as a SOX §404 / EU AI Act Art. 12 audit-trail gap.
            confirm_outcome = _mutate_state(
                orch=orch,
                d=d,
                mutation=CONFIRM_VULN,
                action_label=AuditAction.CONFIRM,
                success_kind=ResolutionKind.CONFIRMED,
                failure_kind=ResolutionKind.CONFIRM_FAILED_PERMISSION,
                unknown_failure_kind=ResolutionKind.CONFIRM_FAILED_UNKNOWN,
                run_id=run_id,
                attestation_ref=None,
                rationale=(reasoning_by_gid.get(d.vuln_gid, "") + " " + d.reason),
                result_key="vulnerabilityConfirm",
                outcome_cls=ResolutionOutcome,
            )
            outcomes.append(confirm_outcome)
            # M4: only attempt issue creation if the CONFIRM mutation succeeded.
            # CONFIRM_FAILED_PERMISSION is the most common failure path — without
            # state authority the orchestrator should not create a follow-up issue.
            if confirm_outcome.kind == ResolutionKind.CONFIRMED:
                vuln = vuln_by_gid.get(d.vuln_gid)
                if vuln is None:
                    LOG.warning(
                        "CONFIRM_AND_REMEDIATE: no vuln in vuln_by_gid for %s; "
                        "emitting HUMAN_DEFERRED so the gap is visible in the run-report",
                        d.vuln_gid,
                    )
                    outcomes.append(
                        ResolutionOutcome(
                            d.vuln_gid,
                            ResolutionKind.HUMAN_DEFERRED,
                            None,
                            "internal: vuln missing from vuln_by_gid",
                        )
                    )
                else:
                    issue_outcome = _create_and_link_issue(
                        orch=orch,
                        issues=issues,
                        vuln=vuln,
                        fp_reasoning=reasoning_by_gid.get(d.vuln_gid, ""),
                        confidence_score=flag_score_by_gid.get(d.vuln_gid),
                        project_id=project_id,
                        run_id=run_id,
                        outcome_cls=ResolutionOutcome,
                    )
                    outcomes.append(issue_outcome)
        elif d.action == PartitionAction.RESOLVE_DETECTED_GONE:
            outcomes.append(
                _mutate_state(
                    orch=orch,
                    d=d,
                    mutation=RESOLVE_VULN,
                    action_label=AuditAction.RESOLVE,
                    success_kind=ResolutionKind.RESOLVED,
                    failure_kind=ResolutionKind.RESOLVE_FAILED_PERMISSION,
                    unknown_failure_kind=ResolutionKind.RESOLVE_FAILED_UNKNOWN,
                    run_id=run_id,
                    attestation_ref=None,
                    rationale=d.reason,
                    result_key="vulnerabilityResolve",
                    outcome_cls=ResolutionOutcome,
                )
            )
        elif d.action == PartitionAction.HUMAN_REVIEW:
            outcomes.append(
                ResolutionOutcome(d.vuln_gid, ResolutionKind.HUMAN_DEFERRED, None)
            )

    return outcomes


def _create_and_link_issue(
    *,
    orch: Orchestrator,
    issues: IssueAPI,
    vuln: Vulnerability,
    fp_reasoning: str,
    confidence_score: float | None,
    project_id: int,
    run_id: str,
    outcome_cls: type,
):
    """Render the UI-shape body + POST the issue + link the vuln to it.

    M4 emits a separate outcome per vuln for the issue-creation result so the
    run-report distinguishes "CONFIRM succeeded, issue creation failed"
    (`ISSUE_CREATE_FAILED`) from "everything succeeded" (`ISSUE_LINKED`).
    The reviewer-peer-dev M4 BLOCKER #2 framing: routing this failure to
    HUMAN_DEFERRED loses the "vuln IS confirmed on server but no issue exists"
    signal — partition logic on the next run won't re-trigger CONFIRM_AND_REMEDIATE
    for an already-CONFIRMED vuln, so the operator silently loses follow-up.
    """
    decision_iso_utc = (
        datetime.datetime.now(datetime.UTC).replace(microsecond=0).isoformat() + "Z"
    ).replace("+00:00", "")
    title = render_issue_title(vuln)
    body = render_issue_body(
        vuln,
        fp_reasoning=fp_reasoning,
        run_id=run_id,
        orchestrator_version=__version__,
        confidence_score=confidence_score,
        decision_iso_utc=decision_iso_utc,
        attested_by=orch.ctx.pat_user_identity,
    )
    if orch.ctx.dry_run:
        LOG.info(
            "dry_run: SKIP issue_create vuln=%s run_id=%s (body_len=%d, title_len=%d)",
            vuln.gid,
            run_id,
            len(body),
            len(title),
            extra={"vuln_gid": vuln.gid, "run_id": run_id, "stage": "issue_create_skipped"},
        )
        return outcome_cls(
            vuln.gid,
            ResolutionKind.ISSUE_LINKED,
            "[DRY RUN - issue not created]",
            None,
        )

    try:
        created = issues.create_issue(
            project_id=project_id,
            title=title,
            description=body,
            confidential=True,
        )
    except RuntimeError as exc:
        LOG.error(
            "issue_create_failed vuln=%s run_id=%s error=%s",
            vuln.gid,
            run_id,
            exc,
            extra={"vuln_gid": vuln.gid, "run_id": run_id, "stage": "issue_create"},
        )
        # Peer-dev M4 BLOCKER #2: ISSUE_CREATE_FAILED (not HUMAN_DEFERRED) so
        # the run-report counts the orphaned-CONFIRMED case explicitly.
        return outcome_cls(vuln.gid, ResolutionKind.ISSUE_CREATE_FAILED, None, str(exc))

    issue_web_url = created.get("web_url") or ""
    issue_id = created.get("id")
    # REST `/issues` returns `id` as the global numeric id. Per
    # reviewer-peer-dev M4 NB #3 + appsec L4: refuse the cast if the response
    # shape is unexpected rather than passing a stringified value to the
    # GraphQL link mutation.
    if not isinstance(issue_id, int):
        msg = (
            f"REST issue create returned non-int id={issue_id!r} "
            f"(type={type(issue_id).__name__}); cannot construct IssueID GID. "
            "Surfacing ISSUE_CREATE_FAILED with the issue web_url so the "
            "operator can link manually."
        )
        LOG.error(
            "issue_id_unexpected_shape vuln=%s run_id=%s issue_url=%s",
            vuln.gid,
            run_id,
            issue_web_url,
            extra={"vuln_gid": vuln.gid, "run_id": run_id, "stage": "issue_create"},
        )
        return outcome_cls(
            vuln.gid, ResolutionKind.ISSUE_CREATE_FAILED, issue_web_url, msg
        )
    issue_gid_str = f"gid://gitlab/Issue/{issue_id}"

    try:
        link_payload = issues.link_vuln_to_issue(
            issue_gid=issue_gid_str, vuln_gid=vuln.gid
        )
    except RuntimeError as exc:
        LOG.warning(
            "vuln_issue_link_failed vuln=%s issue=%s run_id=%s error=%s",
            vuln.gid,
            issue_web_url,
            run_id,
            exc,
            extra={"vuln_gid": vuln.gid, "run_id": run_id, "stage": "issue_link"},
        )
        # Issue exists but link failed — surface the URL so the operator can
        # recover. The link failure is non-blocking in M4 (the issue tracks
        # the vuln by content); E9 verifies the link behavior live.
        return outcome_cls(vuln.gid, ResolutionKind.ISSUE_LINKED, issue_web_url, str(exc))

    errs = link_payload.get("errors") or []
    err_msg = "; ".join(str(e) for e in errs) or None
    if err_msg:
        LOG.warning(
            "vuln_issue_link_errors vuln=%s issue=%s run_id=%s errors=%s",
            vuln.gid,
            issue_web_url,
            run_id,
            err_msg,
            extra={"vuln_gid": vuln.gid, "run_id": run_id, "stage": "issue_link"},
        )
    LOG.info(
        "issue_created_and_linked vuln=%s issue=%s run_id=%s",
        vuln.gid,
        issue_web_url,
        run_id,
        extra={"vuln_gid": vuln.gid, "run_id": run_id, "stage": "issue_link"},
    )
    return outcome_cls(vuln.gid, ResolutionKind.ISSUE_LINKED, issue_web_url, err_msg)


def _mutate_state(
    *,
    orch: Orchestrator,
    d: PartitionDecision,
    mutation: str,
    action_label: AuditAction,
    success_kind: ResolutionKind,
    failure_kind: ResolutionKind,
    unknown_failure_kind: ResolutionKind,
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
    if orch.ctx.dry_run:
        LOG.info(
            "dry_run: SKIP %s mutation vuln=%s run_id=%s "
            "(would have posted %d-char comment)",
            action_label.value,
            d.vuln_gid,
            run_id,
            len(comment),
            extra={
                "vuln_gid": d.vuln_gid,
                "action": action_label.value,
                "run_id": run_id,
                "stage": "state_mutation_skipped",
            },
        )
        return ResolutionOutcome(d.vuln_gid, success_kind, None, None)
    # E6 (live-verified 2026-05-16 on fixture-instance 18.10.6): GitLab returns the
    # permission-denied error at the GraphQL TOP LEVEL (response.errors[]),
    # NOT inside the mutation payload's userErrors. The client.graphql wrapper
    # raises RuntimeError on top-level errors; catch + classify here so the
    # resolve stage records FAILED_PERMISSION outcomes (permission-shape) or
    # FAILED_UNKNOWN outcomes (network / timeout / schema drift / other 5xx)
    # instead of crashing or mis-classifying. Alpha4 (2026-05-16) fixes the
    # alpha3 degenerate-ternary that routed every RuntimeError to
    # FAILED_PERMISSION regardless of cause.
    try:
        data = orch.ctx.client.graphql(mutation, {"id": d.vuln_gid, "comment": comment})
    except RuntimeError as exc:
        err_text = str(exc)
        permission_denied = "don't have permission" in err_text
        outcome_kind = failure_kind if permission_denied else unknown_failure_kind
        LOG.error(
            "state_mutation failed: vuln=%s action=%s run_id=%s "
            "permission_denied=%s outcome=%s error=%s",
            d.vuln_gid,
            action_label.value,
            run_id,
            permission_denied,
            outcome_kind.value,
            err_text,
            extra={
                "vuln_gid": d.vuln_gid,
                "action": action_label.value,
                "run_id": run_id,
                "permission_denied": permission_denied,
                "error": err_text,
                "outcome": outcome_kind.value,
            },
        )
        return ResolutionOutcome(d.vuln_gid, outcome_kind, None, err_text)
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
