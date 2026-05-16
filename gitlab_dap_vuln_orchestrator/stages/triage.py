"""Stage 2: TRIAGE — trigger `sast_fp_detection/v1` + poll latestFlag per vuln."""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import TYPE_CHECKING

from ..api.queries import VULN_POLL_QUERY
from ..api.workflows import WorkflowTrigger
from ..domain.confidence import parse_reasoning
from ..domain.vulnerability import Vulnerability

if TYPE_CHECKING:
    from ..orchestrator import Orchestrator, TriageResult

LOG = logging.getLogger(__name__)


def triage(
    orch: Orchestrator,
    vulns: list[Vulnerability],
    *,
    project_id: int,
) -> list[TriageResult]:
    """Stage 2: TRIAGE — trigger + poll per vuln, fan out at `dap_concurrency`.

    For each selected vulnerability, POST a `sast_fp_detection/v1` workflow
    via `/api/v4/ai/duo_workflows/workflows` and then poll
    `Vulnerability.latestFlag` (origin `ai_sast_fp_detection`) until the flag
    description appears or `poll_timeout_seconds` elapses.

    The `goal` field on the workflow body must be the vulnerability's NUMERIC
    id — passing the GID makes the DAP controller's
    `Vulnerability.find_by_id(goal)` lookup miss and the resulting flow runs
    against a null target. The numeric-id contract is enforced inside
    `WorkflowTrigger.trigger_sast_fp`.

    Falling through the timeout routes the vuln to HUMAN_DEFERRED via
    partition(): an empty reasoning_text yields classification=None, which
    the partition stage maps to HUMAN_REVIEW.
    """
    # Lazy import to break the orchestrator ↔ stages cycle at module-load time.
    from ..orchestrator import TriageResult

    ctx = orch.ctx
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
        client=ctx.client,
        agent_privileges_set=ctx.agent_privileges_set,
        ai_catalog_item_consumer_id=ctx.ai_catalog_item_consumer_id,
        dry_run=ctx.dry_run,
    )

    def _one(v: Vulnerability) -> TriageResult:
        t0 = time.time()
        session = trig.trigger_sast_fp(v.gid, project_id=project_id)
        session_url = session.get("session_url", "") or ""
        reasoning = ""
        flag_status = ""
        flag_confidence_score: float | None = None
        # M7 dry-run: skip the poll loop too. The workflow was not triggered
        # so no latestFlag will ever be written for this vuln. Partition will
        # route the empty classification to HUMAN_REVIEW under dry-run.
        if ctx.dry_run:
            return TriageResult(
                vuln_gid=v.gid,
                classification=None,
                reasoning_text="[DRY RUN - trigger skipped]",
                ai_session_url=session_url,
                latency_seconds=time.time() - t0,
            )
        for _ in range(ctx.poll_timeout_seconds // 5):
            time.sleep(5)
            data = ctx.client.graphql(VULN_POLL_QUERY, {"id": v.gid})
            vrec = (data or {}).get("vulnerability") or {}
            flag = vrec.get("latestFlag") or {}
            if (flag.get("origin") or "") == "ai_sast_fp_detection":
                reasoning = flag.get("description") or ""
                flag_status = flag.get("status") or ""
                flag_confidence_score = flag.get("confidenceScore")
                if flag_status or reasoning:
                    break
        conf = parse_reasoning(
            reasoning,
            false_positive_flag=v.false_positive_flag,
            markers=ctx.confidence_markers,
            flag_status=flag_status,
            flag_confidence_score=flag_confidence_score,
        )
        # v0.2.0-alpha1 reviewer-agent finding #2 + SPEC §3.7: surface
        # the regex-fallback classification at WARN so an auditor can see
        # when the structured-flag path missed.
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
    with ThreadPoolExecutor(max_workers=ctx.dap_concurrency) as pool:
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
