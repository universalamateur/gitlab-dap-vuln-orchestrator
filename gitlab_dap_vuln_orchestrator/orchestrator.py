"""Orchestrator: 6-stage pipeline. Stages added incrementally; M2 covers 1-4."""
from __future__ import annotations

import datetime
import logging
import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from urllib.parse import quote

from . import __version__
from .api.client import GitlabClient
from .api.mutations import (
    CONFIRM_VULN,
    CREATE_ISSUE_FROM_VULNS,
    DISMISS_VULN_FP,
    DISMISS_VULNS_BULK,
    RESOLVE_VULN,
)
from .api.queries import VULN_POLL_QUERY, VULN_STATE_QUERY, VULNERABILITIES_QUERY
from .api.version import GitlabVersion
from .api.workflows import WorkflowTrigger
from .config import AutoDismissFP
from .domain import Classification, PartitionAction, ResolutionKind
from .domain.audit import AuditAction, format_mutation_comment
from .domain.confidence import DEFAULT_MARKERS, parse_reasoning
from .domain.sanitize import sanitize_for_markdown, sanitize_title
from .domain.triage import PartitionDecision
from .domain.triage import partition as partition_one
from .domain.vulnerability import Vulnerability

LOG = logging.getLogger(__name__)

_PROJECT_GID_RE = re.compile(r"^gid://gitlab/Project/(\d+)$")
_BULK_LIMIT = 100

# v0.2 M1: phase → (state filter, hasIssues, hasMergeRequest). Used by select()
# to scope what enters the pipeline. "all" maps to the FP phase for the
# single-select-call path; M6 will fan out and call select() once per phase.
_PHASE_SELECT_FILTERS: dict[str, tuple[list[str], bool | None, bool | None]] = {
    "fp-only":   (["DETECTED"], False, False),
    "remediate": (["CONFIRMED"], False, False),
    "resolve":   (["CONFIRMED"], None, None),
    "all":       (["DETECTED"], False, False),
}


@dataclass(frozen=True)
class TriageResult:
    vuln_gid: str
    classification: Classification | None  # None until parsed in Stage 3
    reasoning_text: str
    ai_session_url: str
    latency_seconds: float
    # v0.1.4: structured signals from Vulnerability.latestFlag — preferred
    # over reasoning_text regex when present. Empty/None when the poll
    # timed out before DAP wrote the flag.
    flag_status: str = ""
    flag_confidence_score: float | None = None


@dataclass(frozen=True)
class ResolutionOutcome:
    vuln_gid: str
    kind: ResolutionKind
    artifact_url: str | None
    error: str | None = None


@dataclass(frozen=True)
class ValidationResult:
    """Stage 5 outcome per vuln.

    pipeline_url is None in v0.1 — pipeline polling is deferred to v0.2
    (V0.2-PUNCHLIST #20). The state re-query is sufficient when the customer
    has VMP auto_resolve policy active (SPEC §8 customer setup step 8).
    """

    vuln_gid: str
    post_state: str
    auto_resolved: bool
    pipeline_url: str | None
    notes: str


@dataclass
class RunRecord:
    """Aggregate output of a single Orchestrator.run() invocation.

    Stage 5 fills `validations` (M3); Stage 6 renders this to JSON + Markdown.
    """

    run_id: str
    project_path: str
    version: GitlabVersion
    vulns: list[Vulnerability]
    triage: list[TriageResult]
    decisions: list[PartitionDecision]
    outcomes: list[ResolutionOutcome]
    validations: list[ValidationResult] = field(default_factory=list)


def _make_run_id() -> str:
    """Stable run-id format: <UTC timestamp>-<8 hex>.

    Used in dismiss comments + run-report directory + audit cross-referencing.
    Widened from 6 → 8 hex chars in v0.2.0-alpha1 per reviewer-secops finding
    #3: 24 bits of entropy hits birthday-collision odds in parallel CI on the
    same project + same UTC second; 32 bits keeps the audit trail joinable
    across sharded runs.
    """
    now = datetime.datetime.now(datetime.UTC)
    return now.strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)


@dataclass
class OrchestratorContext:
    """DI container — passed to every stage method.

    Errata E2: severity / report_types use field(default_factory) instead of
    None + __post_init__ guard. poll_timeout_seconds is declared here so
    Stage 2 TRIAGE (M2.T8) reads it from a single source of truth.
    """

    client: GitlabClient
    version: GitlabVersion
    project_path: str
    max_vulns: int = 100
    severity: list[str] = field(default_factory=lambda: ["CRITICAL", "HIGH"])
    report_types: list[str] = field(default_factory=lambda: ["SAST"])
    dap_concurrency: int = 3
    poll_timeout_seconds: int = 300
    auto_dismiss_mode: str = "never"  # v0.1.x legacy; v0.2 reads auto_dismiss_fp.
    validate_enabled: bool = True
    confidence_markers: list[str] = field(default_factory=lambda: list(DEFAULT_MARKERS))
    agent_privileges_set: str = "standard"
    retry_attempts: int = 3
    # v0.2 M1: scopes what enters the pipeline. M6 will wire the `--phase`
    # CLI flag + fan run() across phases when phase=="all".
    phase: str = "all"
    # v0.2 M3: the YAML attestation gate that activates auto-dismiss-FP.
    # Default = mode:never → all FPs route to HUMAN_REVIEW.
    auto_dismiss_fp: AutoDismissFP = field(default_factory=AutoDismissFP)


class Orchestrator:
    """Six-stage pipeline. Each stage method is independently invocable.

    `_project_id_cache` is populated as a side effect of select() (parsed from
    the GraphQL `project.id` GID). resolve_project_id() falls back to a REST
    probe when select() has not yet run. M2.T4 (DAP trigger) and M2.T9 (bulk
    mutations) consume the numeric id; this is the canonical source.
    """

    def __init__(self, ctx: OrchestratorContext) -> None:
        self.ctx = ctx
        self._project_id_cache: int | None = None

    # ------------------------------------------------------------------
    # Errata E3 — project numeric id resolution
    # ------------------------------------------------------------------

    def resolve_project_id(self) -> int:
        """Return the project's numeric id.

        Cached after the first call. If select() has run, the cache is already
        populated from the GraphQL project.id GID. Otherwise, falls back to a
        REST GET /api/v4/projects/<url-encoded path>.
        """
        if self._project_id_cache is not None:
            return self._project_id_cache
        encoded = quote(self.ctx.project_path, safe="")
        resp = self.ctx.client.rest_get(f"/api/v4/projects/{encoded}")
        if resp.status_code != 200:
            raise RuntimeError(
                f"Project id lookup failed for {self.ctx.project_path!r}: "
                f"HTTP {resp.status_code}"
            )
        body = resp.json()
        pid = int(body["id"])
        self._project_id_cache = pid
        return pid

    @staticmethod
    def _parse_project_gid(gid: str | None) -> int | None:
        if not gid:
            return None
        m = _PROJECT_GID_RE.match(gid)
        return int(m.group(1)) if m else None

    # ------------------------------------------------------------------
    # Stage 1 — SELECT
    # ------------------------------------------------------------------

    def select(self) -> list[Vulnerability]:
        """Stage 1: SELECT.

        Walks Project.vulnerabilities with server-side filters; paginates via
        endCursor. Caps at ctx.max_vulns. Side effect: caches project numeric
        id from the first response's project.id GID (errata E3).
        """
        out: list[Vulnerability] = []
        cursor: str | None = None
        if self.ctx.phase not in _PHASE_SELECT_FILTERS:
            LOG.warning(
                "Unknown --phase %r; falling back to 'all' filter. "
                "Supported phases: %s",
                self.ctx.phase,
                sorted(_PHASE_SELECT_FILTERS),
            )
        state_filter, has_issues, has_mr = _PHASE_SELECT_FILTERS.get(
            self.ctx.phase, _PHASE_SELECT_FILTERS["all"]
        )
        while True:
            data = self.ctx.client.graphql(
                VULNERABILITIES_QUERY,
                {
                    "fullPath": self.ctx.project_path,
                    "state": state_filter,
                    "severity": self.ctx.severity,
                    "reportType": self.ctx.report_types,
                    "hasIssues": has_issues,
                    "hasMergeRequest": has_mr,
                    "first": min(100, self.ctx.max_vulns - len(out)),
                    "after": cursor,
                },
            )
            project = (data or {}).get("project") or {}
            # Errata E3: cache numeric id on first response.
            if self._project_id_cache is None:
                self._project_id_cache = self._parse_project_gid(project.get("id"))
            connection = project.get("vulnerabilities") or {}
            for node in connection.get("nodes") or []:
                out.append(Vulnerability.from_graphql_node(node))
                if len(out) >= self.ctx.max_vulns:
                    return out
            page_info = connection.get("pageInfo") or {}
            if not page_info.get("hasNextPage"):
                break
            cursor = page_info.get("endCursor")
            if not cursor:
                # Defensive guard: a misbehaving server can return
                # hasNextPage=true with endCursor=null. Without this guard
                # we would loop forever issuing the same after:null query.
                break
        return out

    # ------------------------------------------------------------------
    # Stage 2 — TRIAGE
    # ------------------------------------------------------------------

    def triage(
        self, vulns: list[Vulnerability], *, project_id: int
    ) -> list[TriageResult]:
        """Stage 2: TRIAGE — trigger + poll.

        For each selected vulnerability, POST a `sast_fp_detection/v1`
        workflow via `/api/v4/ai/duo_workflows/workflows` and then poll
        `Vulnerability.latestFlag` (origin `ai_sast_fp_detection`) until
        the flag description appears or `poll_timeout_seconds` elapses.

        The `goal` field on the workflow body must be the vulnerability's
        NUMERIC id — passing the GID makes the DAP controller's
        `Vulnerability.find_by_id(goal)` lookup miss and the resulting flow
        runs against a null target (earlier orchestrator runs hit this and
        got 201s but `latestFlag` never populated). The numeric-id contract
        is enforced inside `WorkflowTrigger.trigger_sast_fp`.

        Falling through the timeout routes the vuln to HUMAN_DEFERRED via
        partition(): an empty reasoning_text yields classification=None,
        which the partition stage maps to HUMAN_REVIEW.
        """
        if not vulns:
            return []

        # SPEC §3 promises "skip vulns with existing reasoning"; not yet
        # implemented (V0.2-PUNCHLIST #19). Until then, each invocation
        # fires a fresh trigger per vuln — surface the credit cost so CI
        # operators don't reload the orchestrator on a tight loop without
        # noticing.
        LOG.warning(
            "re-triggering %d vulns; each consumes 1 DAP credit. "
            "V0.2-PUNCHLIST #19 will skip already-triaged vulns.",
            len(vulns),
        )
        trig = WorkflowTrigger(
            client=self.ctx.client,
            agent_privileges_set=self.ctx.agent_privileges_set,
        )

        def _one(v: Vulnerability) -> TriageResult:
            t0 = time.time()
            session = trig.trigger_sast_fp(v.gid, project_id=project_id)
            session_url = session.get("session_url", "") or ""
            reasoning = ""
            flag_status = ""
            flag_confidence_score: float | None = None
            for _ in range(self.ctx.poll_timeout_seconds // 5):
                time.sleep(5)
                data = self.ctx.client.graphql(VULN_POLL_QUERY, {"id": v.gid})
                vrec = (data or {}).get("vulnerability") or {}
                flag = vrec.get("latestFlag") or {}
                if (flag.get("origin") or "") == "ai_sast_fp_detection":
                    reasoning = flag.get("description") or ""
                    flag_status = flag.get("status") or ""
                    flag_confidence_score = flag.get("confidenceScore")
                    # Done as soon as we have ANY structured signal —
                    # status alone is authoritative; description follows.
                    if flag_status or reasoning:
                        break
            conf = parse_reasoning(
                reasoning,
                false_positive_flag=v.false_positive_flag,
                markers=self.ctx.confidence_markers,
                flag_status=flag_status,
                flag_confidence_score=flag_confidence_score,
            )
            # v0.2.0-alpha1 reviewer-agent finding #2 + SPEC §3.7: the
            # regex-fallback classification is fragile; surface it as a
            # WARN so an auditor can see when the structured-flag path
            # missed (DAP poll timeout, unknown status, etc.).
            if conf.fragility_warning:
                LOG.warning(
                    "regex-fallback classification on %s: %s "
                    "(no structured flag.status — DAP poll likely timed out)",
                    v.gid,
                    conf.fragility_warning,
                )
            return TriageResult(
                vuln_gid=v.gid,
                classification=conf.classification,
                reasoning_text=reasoning,
                ai_session_url=session_url,
                latency_seconds=time.time() - t0,
                flag_status=flag_status,
                flag_confidence_score=flag_confidence_score,
            )

        results: list[TriageResult] = []
        with ThreadPoolExecutor(max_workers=self.ctx.dap_concurrency) as pool:
            futures = {pool.submit(_one, v): v for v in vulns}
            for fut in as_completed(futures):
                try:
                    results.append(fut.result())
                except Exception as exc:
                    failed_vuln = futures[fut]
                    LOG.error(
                        "triage worker raised for %s: %s — routing to HUMAN_DEFERRED",
                        failed_vuln.gid,
                        exc,
                    )
                    results.append(
                        TriageResult(
                            vuln_gid=failed_vuln.gid,
                            classification=None,
                            reasoning_text="",
                            ai_session_url="",
                            latency_seconds=0.0,
                        )
                    )
        return results

    # ------------------------------------------------------------------
    # Stage 3 — PARTITION
    # ------------------------------------------------------------------

    def partition(
        self,
        vulns: list[Vulnerability],
        triage_results: list[TriageResult],
    ) -> list[PartitionDecision]:
        """Stage 3: PARTITION (pure)."""
        by_gid = {v.gid: v for v in vulns}
        decisions: list[PartitionDecision] = []
        for tr in triage_results:
            v = by_gid.get(tr.vuln_gid)
            if v is None:
                continue
            conf = parse_reasoning(
                tr.reasoning_text,
                false_positive_flag=v.false_positive_flag,
                markers=self.ctx.confidence_markers,
                flag_status=tr.flag_status,
                flag_confidence_score=tr.flag_confidence_score,
            )
            decisions.append(
                partition_one(
                    v,
                    conf,
                    auto_dismiss_fp=self.ctx.auto_dismiss_fp,
                    phase=self.ctx.phase,
                    supports_v2=self.ctx.version.capabilities.supports_aiaction_resolve,
                )
            )
        return decisions

    # ------------------------------------------------------------------
    # Stage 4 — RESOLVE (V1 path)
    # ------------------------------------------------------------------

    def resolve(
        self,
        vulns: list[Vulnerability],
        decisions: list[PartitionDecision],
        triage_results: list[TriageResult],
        *,
        project_id: int,
        run_id: str,
    ) -> list[ResolutionOutcome]:
        """Stage 4: RESOLVE (V1 path).

        Errata E4: dismiss comment is "Triaged by gitlab-dap-vuln-orchestrator
        <run_id>: <sanitized 2000-char FP-reasoning excerpt>". One comment per
        chunk; the excerpt comes from the FIRST FP-classified vuln in the chunk
        (caller-side simplification — full per-vuln reasoning lives in the JSON
        run-report).

        Errata E5: when a file group splits into k chunks (k > 1), each created
        issue is post-renamed to suffix `(i of k)` via REST PUT.

        Errata E9: do NOT author an issue body. vulnerabilitiesCreateIssue does
        not accept body input; GitLab auto-generates one from the linked vulns.
        """
        outcomes: list[ResolutionOutcome] = []
        reasoning_by_gid = {tr.vuln_gid: tr.reasoning_text for tr in triage_results}

        # Group decisions by action + batch_key (file).
        dismiss_ids = [d.vuln_gid for d in decisions if d.action == PartitionAction.DISMISS_AS_FP]
        issue_buckets: dict[str, list[str]] = {}
        for d in decisions:
            if d.action == PartitionAction.CREATE_ISSUE:
                issue_buckets.setdefault(d.batch_key or "__unspecified__", []).append(d.vuln_gid)

        # Bulk dismiss (errata E4).
        for chunk in _chunked(dismiss_ids, _BULK_LIMIT):
            # Pick the first vuln's reasoning text as the excerpt for this chunk.
            excerpt_raw = reasoning_by_gid.get(chunk[0], "") if chunk else ""
            excerpt = sanitize_for_markdown(excerpt_raw, max_len=2000)
            comment = f"Triaged by gitlab-dap-vuln-orchestrator {run_id}: {excerpt}"
            data = self.ctx.client.graphql(
                DISMISS_VULNS_BULK,
                {"ids": chunk, "reason": "FALSE_POSITIVE", "comment": comment},
            )
            errs = ((data or {}).get("vulnerabilitiesDismiss") or {}).get("errors") or []
            err_msg = "; ".join(errs) or None
            for gid in chunk:
                outcomes.append(
                    ResolutionOutcome(gid, ResolutionKind.DISMISSED, None, err_msg)
                )

        # File-grouped issue creation (errata E5 + E9).
        gql_project_id = f"gid://gitlab/Project/{project_id}"
        for _file, ids in issue_buckets.items():
            chunks = list(_chunked(ids, _BULK_LIMIT))
            n = len(chunks)
            for i, chunk in enumerate(chunks, start=1):
                data = self.ctx.client.graphql(
                    CREATE_ISSUE_FROM_VULNS,
                    {"projectId": gql_project_id, "ids": chunk},
                )
                payload = (data or {}).get("vulnerabilitiesCreateIssue") or {}
                issue = payload.get("issue") or {}
                url = issue.get("webUrl")
                errs = payload.get("errors") or []
                err_msg = "; ".join(errs) or None

                # E5: post-rename when a file split into multiple chunks.
                if n > 1 and issue.get("iid") and not err_msg:
                    self._suffix_issue_title(
                        project_id=project_id,
                        issue_iid=int(issue["iid"]),
                        original_title=issue.get("title") or "",
                        suffix=f"({i} of {n})",
                    )

                for gid in chunk:
                    outcomes.append(
                        ResolutionOutcome(gid, ResolutionKind.ISSUE_LINKED, url, err_msg)
                    )

        # TRIGGER_RESOLVE — V2 path on 18.11+. v0.1 only ships the V1 path
        # (CREATE_ISSUE), so this branch logs and routes to HUMAN_DEFERRED so
        # the outcome list stays in 1:1 correspondence with the decision list.
        # Removing this no-op is part of the V2-activation work in v0.2 once
        # the customer instance reaches 18.11. See V0.2-PUNCHLIST #8.
        for d in decisions:
            if d.action == PartitionAction.TRIGGER_RESOLVE:
                LOG.warning(
                    "TRIGGER_RESOLVE on %s: V2 path not active in v0.1; "
                    "emitting HUMAN_DEFERRED for vuln %s",
                    self.ctx.version.raw,
                    d.vuln_gid,
                )
                outcomes.append(
                    ResolutionOutcome(d.vuln_gid, ResolutionKind.HUMAN_DEFERRED, None)
                )

        # v0.2 M3 — per-vuln state-transition mutations.
        flag_score_by_gid = {
            tr.vuln_gid: tr.flag_confidence_score for tr in triage_results
        }
        for d in decisions:
            if d.action == PartitionAction.DISMISS_VIA_FP_FLAG:
                outcomes.append(
                    self._mutate_state(
                        d=d,
                        mutation=DISMISS_VULN_FP,
                        action_label=AuditAction.FP_DISMISS,
                        success_kind=ResolutionKind.DISMISSED,
                        failure_kind=ResolutionKind.DISMISS_FAILED_PERMISSION,
                        run_id=run_id,
                        attestation_ref=self.ctx.auto_dismiss_fp.attestation_ref,
                        rationale=(reasoning_by_gid.get(d.vuln_gid, "") + " " + d.reason),
                        result_key="vulnerabilityDismiss",
                        confidence_score=flag_score_by_gid.get(d.vuln_gid),
                    )
                )
            elif d.action == PartitionAction.CONFIRM_AND_REMEDIATE:
                # M3 ships the confirm half; M4 will follow up with issue +
                # developer-flow. The outcome is CONFIRMED rather than
                # ISSUE_LINKED so the run-report cleanly shows "M3 work done,
                # M4 remediation pending" until M4 lands.
                outcomes.append(
                    self._mutate_state(
                        d=d,
                        mutation=CONFIRM_VULN,
                        action_label=AuditAction.CONFIRM,
                        success_kind=ResolutionKind.CONFIRMED,
                        failure_kind=ResolutionKind.CONFIRM_FAILED_PERMISSION,
                        run_id=run_id,
                        attestation_ref=None,  # CONFIRM does not require attestation
                        rationale=d.reason,
                        result_key="vulnerabilityConfirm",
                    )
                )
            elif d.action == PartitionAction.RESOLVE_DETECTED_GONE:
                outcomes.append(
                    self._mutate_state(
                        d=d,
                        mutation=RESOLVE_VULN,
                        action_label=AuditAction.RESOLVE,
                        success_kind=ResolutionKind.RESOLVED,
                        failure_kind=ResolutionKind.RESOLVE_FAILED_PERMISSION,
                        run_id=run_id,
                        attestation_ref=None,
                        rationale=d.reason,
                        result_key="vulnerabilityResolve",
                    )
                )

        # HUMAN_REVIEW gets recorded.
        for d in decisions:
            if d.action == PartitionAction.HUMAN_REVIEW:
                outcomes.append(
                    ResolutionOutcome(d.vuln_gid, ResolutionKind.HUMAN_DEFERRED, None)
                )

        return outcomes

    def _mutate_state(
        self,
        *,
        d: PartitionDecision,
        mutation: str,
        action_label: AuditAction,
        success_kind: ResolutionKind,
        failure_kind: ResolutionKind,
        run_id: str,
        attestation_ref: str | None,
        rationale: str,
        result_key: str,
        confidence_score: float | None = None,
    ) -> ResolutionOutcome:
        """Run one per-vuln state-transition mutation with the 5-field audit
        comment, and translate the response into a `ResolutionOutcome`.

        Logging: emit a `LOG.info("state_mutation", ...)` line on success and
        `LOG.error(...)` on failure — Reviewer-SecOps BLOCKER fix. The
        structured `extra` payload is intentionally compatible with downstream
        SIEM ingestion (one event per mutation per vuln).

        Pattern-matches the permission-denied error shape from E6
        (`docs/dap-claim-experiments.md`): GraphQL returns an `errors` array
        with `message` containing ``don't have permission`` AND a `null`
        mutation payload. On match → emit `<XXX>_FAILED_PERMISSION`. Any other
        error → still emit `<XXX>_FAILED_PERMISSION` (until M9 introduces a
        distinct generic-error outcome class) but the `error` field carries
        the verbatim message so the operator can disambiguate.
        """
        comment = format_mutation_comment(
            action=action_label,
            run_id=run_id,
            orchestrator_version=__version__,
            attestation=attestation_ref,
            rationale=rationale,
            confidence_score=confidence_score,
        )
        data = self.ctx.client.graphql(
            mutation, {"id": d.vuln_gid, "comment": comment}
        )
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

    # ------------------------------------------------------------------
    # Stage 5 — VALIDATE
    # ------------------------------------------------------------------

    def validate(
        self,
        outcomes: list[ResolutionOutcome],
        *,
        skip: bool = False,
    ) -> list[ValidationResult]:
        """Stage 5: VALIDATE.

        Re-queries Vulnerability.state for each ISSUE_LINKED / MR_CREATED outcome
        and records whether VMP auto_resolve has closed the loop. Pipeline polling
        and human-merged-fix detection are deferred to v0.2 — see V0.2-PUNCHLIST
        #20 and #21.

        skip: when True (e.g. --skip-validate flag), returns empty list without
        any GraphQL calls. Same as ctx.validate_enabled=False.
        """
        if skip:
            return []

        results: list[ValidationResult] = []
        for o in outcomes:
            # Only ISSUE_LINKED (V1) and MR_CREATED (V2 dead-code in v0.1) are
            # candidates for state re-query. DISMISSED and HUMAN_DEFERRED are
            # already-terminal from the orchestrator's perspective.
            if o.kind not in (ResolutionKind.ISSUE_LINKED, ResolutionKind.MR_CREATED):
                continue
            data = self.ctx.client.graphql(VULN_STATE_QUERY, {"id": o.vuln_gid})
            vrec = (data or {}).get("vulnerability") or {}
            post_state = vrec.get("state") or "UNKNOWN"
            auto_resolved = post_state == "RESOLVED"
            note = (
                "VMP auto_resolve closed the loop"
                if auto_resolved
                else f"vuln still {post_state}; awaiting fix merge + scanner re-run"
            )
            results.append(
                ValidationResult(
                    vuln_gid=o.vuln_gid,
                    post_state=post_state,
                    auto_resolved=auto_resolved,
                    pipeline_url=None,  # deferred to v0.2 (V0.2-PUNCHLIST #20)
                    notes=note,
                )
            )
        return results

    # ------------------------------------------------------------------
    # Stage 1-4 — run() pipeline
    # ------------------------------------------------------------------

    def run(self) -> RunRecord:
        """End-to-end pipeline. M3 adds Stage 5 VALIDATE."""
        run_id = _make_run_id()
        vulns = self.select()
        project_id = self.resolve_project_id()
        triage = self.triage(vulns, project_id=project_id)
        decisions = self.partition(vulns, triage)
        outcomes = self.resolve(
            vulns, decisions, triage, project_id=project_id, run_id=run_id
        )
        validations = self.validate(outcomes, skip=not self.ctx.validate_enabled)
        return RunRecord(
            run_id=run_id,
            project_path=self.ctx.project_path,
            version=self.ctx.version,
            vulns=vulns,
            triage=triage,
            decisions=decisions,
            outcomes=outcomes,
            validations=validations,
        )

    def _suffix_issue_title(
        self,
        *,
        project_id: int,
        issue_iid: int,
        original_title: str,
        suffix: str,
    ) -> None:
        """E5: append `(k of N)` suffix to a chunked issue title via REST.

        vulnerabilitiesCreateIssue does not let us set the title at create
        time. We post-rename via PUT /projects/:id/issues/:iid. Failures here
        are logged but not fatal — the issue is still created.
        """
        path = f"/api/v4/projects/{project_id}/issues/{issue_iid}"
        new_title = f"{sanitize_title(original_title, max_len=200)} {suffix}".strip()
        try:
            resp = self.ctx.client.rest_put(path, json={"title": new_title})
        except Exception as exc:
            LOG.warning("Issue title suffix failed for !%d: %s", issue_iid, exc)
            return
        if resp.status_code >= 400:
            LOG.warning(
                "Issue title suffix HTTP %d for !%d", resp.status_code, issue_iid
            )


def _chunked(seq: list, n: int):
    """Yield successive ``n``-sized chunks from ``seq``."""
    for i in range(0, len(seq), n):
        yield seq[i : i + n]


def _is_permission_error(errors: list) -> bool:
    """Detect the GraphQL permission-denied shape for v0.2 M3 mutations.

    Per E6 in `docs/dap-claim-experiments.md`: GitLab returns an error of
    shape `{"message": "The resource that you are attempting to access does
    not exist or you don't have permission to perform this action", ...}`
    when the PAT user lacks `:admin_vulnerability`. Pattern-match on the
    English substring ``don't have permission`` so we route to
    `<XXX>_FAILED_PERMISSION` outcomes per `DAP-AUTH-CONSTRAINTS.md` §3.8.1.
    """
    for err in errors or []:
        message = str(err.get("message") or "") if isinstance(err, dict) else str(err)
        if "don't have permission" in message:
            return True
    return False
