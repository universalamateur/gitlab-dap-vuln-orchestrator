"""Click CLI surface.

v0.1 ships only the `run` subcommand (per V0.2-PUNCHLIST #8 — additional
subcommands deferred to v0.2 when a second caller appears).

Exit codes per SPEC §4:
  0 — all processed successfully (or no eligible vulns)
  1 — run completed; at least one vuln errored
  2 — aborted by --max-failures (not yet implemented in v0.1)
  3 — auth failure (401/403)
  4 — connectivity / DNS
  5 — configuration error
  6 — unexpected runtime error (stub run-report written; inspect run-report.json)
"""
from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path

import click
import requests

from .api.client import GitlabClient
from .api.retry import AuthError, ConnectivityError
from .api.version import detect
from .compliance import check_separation_of_duties
from .config import Config, load_config
from .orchestrator import Orchestrator, OrchestratorContext, RunRecord, _make_run_id
from .reporting import render_json, render_markdown

LOG = logging.getLogger(__name__)


def _configure_logging(level_name: str) -> None:
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s — %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )


def _build_context(cfg: Config) -> OrchestratorContext:
    """Build OrchestratorContext + GitlabClient. Raises AuthError if GL_PAT missing."""
    token = os.environ.get("GL_PAT", "")
    if not token:
        click.echo(
            "Error: GL_PAT env var is required (service-account PAT, scope=api).",
            err=True,
        )
        sys.exit(5)
    if not cfg.project:
        click.echo(
            "Error: project is required (CLI --project, env PROJECT, or config gitlab.project).",
            err=True,
        )
        sys.exit(5)

    client = GitlabClient(
        host=cfg.gitlab_host,
        token=token,
        timeout=cfg.http_timeout_seconds,
        max_attempts=cfg.retry_attempts,
    )

    # Use the client's session so detect() goes through the same Session
    # (and shares the rate-limit observation surface). The PAT is threaded
    # through because /api/v4/version requires authentication on GitLab.com.
    version = detect(client.session, cfg.gitlab_host, token=token)
    LOG.info(
        "GitLab version detected: %s (%s); supports_aiaction_resolve=%s",
        version.raw,
        version.deployment.value,
        version.capabilities.supports_aiaction_resolve,
    )

    # v0.2 M3: separation-of-duties gate. No-op when auto_dismiss_fp.mode=never.
    # Exits 6 (SoD violation) or 5 (cannot verify identity) on failure.
    check_separation_of_duties(cfg.auto_dismiss_fp, client)

    # v0.2 M4 reviewer-compliance BLOCKER #2: cache the PAT-user identity
    # (preferring `username`, falling back to `name` then `email`) so the
    # issue body in `_create_and_link_issue` carries the operator identity
    # without re-querying `/api/v4/user` per vuln. Best-effort; empty if the
    # lookup fails (the body falls back to `recorded_by` line omission).
    pat_user_identity = ""
    pat_user_id: int | None = None
    try:
        user = client.current_user()
        pat_user_identity = (
            user.get("username") or user.get("name") or user.get("email") or ""
        )
        raw_id = user.get("id")
        if isinstance(raw_id, int):
            pat_user_id = raw_id
    except Exception as exc:
        LOG.warning("could not resolve PAT-user identity for issue-body: %s", exc)

    # Reviewer-Compliance finding #2: surface the UK FCA SYSC 9.1.1R 5-year
    # retention mismatch when auto_dismiss_fp.mode=attested is set without a
    # records-retention override. Also emit a structured LOG.warning per
    # reviewer-secops finding #1 so SIEM ingestion captures the ICFR-control
    # activation event without parsing raw stderr.
    if cfg.auto_dismiss_fp.mode == "attested":
        LOG.warning(
            "attested_mode_activated mode=attested attestation_ref=%s",
            cfg.auto_dismiss_fp.attestation_ref,
            extra={
                "event": "attested_mode_activated",
                "attestation_ref": cfg.auto_dismiss_fp.attestation_ref,
            },
        )
        click.echo(
            "Warning: auto_dismiss_fp.mode=attested activates ICFR-relevant "
            "automated controls. Confirm your records-retention policy "
            "satisfies UK FCA SYSC 9.1.1R (>= 5 years where applicable), "
            "EU AI Act Art. 12(4) (high-risk-system logging), and NIS2 "
            "Art. 21(3) (incident-record retention). See "
            "docs/dap-fp-flow-behavior.md §10.2.1.",
            err=True,
        )

    return OrchestratorContext(
        client=client,
        version=version,
        project_path=cfg.project,
        max_vulns=cfg.max_vulns,
        severity=[s.upper() for s in cfg.severity],
        report_types=[r.upper() for r in cfg.report_types],
        dap_concurrency=cfg.max_concurrent_flows,
        poll_timeout_seconds=cfg.poll_timeout_seconds,
        auto_dismiss_mode=cfg.auto_dismiss,
        validate_enabled=cfg.validate_enabled,
        confidence_markers=cfg.confidence_markers,
        agent_privileges_set=cfg.agent_privileges_set,
        retry_attempts=cfg.retry_attempts,
        auto_dismiss_fp=cfg.auto_dismiss_fp,
        phase=cfg.phase,
        ai_catalog_item_consumer_id=cfg.ai_catalog_item_consumer_id,
        dry_run=cfg.dry_run,
        pat_user_identity=pat_user_identity,
        pat_user_id=pat_user_id,
    )


def _write_reports(record: RunRecord, output_dir: Path, formats: list[str]) -> dict[str, Path]:
    """Write JSON + Markdown to runs/<run_id>/. Returns the paths written.

    The run-report directory is chmod 0700 per `dap-fp-flow-behavior.md`
    §10.4 — the JSON tier carries verbatim LLM reasoning + vuln payloads;
    Reporter-only visibility within GitLab is not enough on a shared CI
    runner where the FS permissions can be wider than the GitLab ACL.
    """
    target = output_dir / record.run_id
    target.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target, 0o700)
    except OSError as exc:
        LOG.warning("could not chmod %s to 0700: %s", target, exc)
    written: dict[str, Path] = {}
    if "json" in formats:
        path = target / "run-report.json"
        path.write_text(render_json(record))
        written["json"] = path
    if "markdown" in formats:
        path = target / "run-report.md"
        path.write_text(render_markdown(record))
        written["markdown"] = path
    return written


def _exit_code_for_record(record: RunRecord) -> int:
    """0 if all ok, 1 if any outcome carries an error."""
    if any(o.error for o in record.outcomes):
        return 1
    return 0


@click.group(invoke_without_command=False)
@click.option("--config", "config_path", type=click.Path(dir_okay=False), default=None,
              help="Path to a YAML config file. Overrides env / defaults.")
@click.option("--gitlab-host", "gitlab_host", default=None,
              help="GitLab host (e.g. https://gitlab.com).")
@click.option("--project", "project", default=None,
              help="Project path (e.g. group/path/to/project).")
@click.option("--max-vulns", "max_vulns", type=int, default=None,
              help="Cap the number of vulns processed in this run.")
@click.option("--severity", "severity", default=None,
              help="Comma-separated severities (default: critical,high).")
@click.option("--report-types", "report_types", default=None,
              help="Comma-separated report types (default: sast).")
@click.option("--auto-dismiss", "auto_dismiss",
              type=click.Choice(["never"]),
              default=None,
              help="auto_dismiss mode. Only 'never' is supported in v0.1.x. "
                   "conservative + aggressive land in v0.2.")
@click.option("--phase", "phase",
              type=click.Choice(["fp-only", "remediate", "resolve", "all"]),
              default=None,
              help="Lifecycle phase scope. fp-only: triage DETECTED vulns; "
                   "remediate: act on CONFIRMED w/o issue; resolve: sweep "
                   "CONFIRMED+resolvedOnDefaultBranch; all: chain all "
                   "phases (partial until M6 — currently runs fp-only).")
@click.option("--dap-concurrency", "dap_concurrency", type=int, default=None,
              help="Max concurrent DAP triggers. Default: 3.")
@click.option("--ai-catalog-item-consumer-id", "ai_catalog_item_consumer_id",
              type=int, default=None,
              help="AI Catalog item-consumer id for the project's foundational "
                   "flow. REQUIRED on 18.11+ Dedicated tenants without "
                   "composite-identity binding (otherwise Gate 3 trips: "
                   "'Service account is required'). Obtain via the admin UI "
                   "registration step — see DAP-AUTH-CONSTRAINTS.md §4. "
                   "Unused on 18.10.x.")
@click.option("--dry-run/--no-dry-run", "dry_run", default=None,
              help="Skip all state-mutating calls (DAP trigger, vuln mutations, "
                   "REST issue create, vuln-issue link). Read-only stages still "
                   "run. The run-report carries a [DRY RUN] watermark. Verify "
                   "via E16: GraphQL vuln-count before/after is unchanged.")
@click.option("--verbose", is_flag=True, default=False,
              help="Set log level to DEBUG.")
@click.pass_context
def cli(
    ctx: click.Context,
    config_path: str | None,
    gitlab_host: str | None,
    project: str | None,
    max_vulns: int | None,
    severity: str | None,
    report_types: str | None,
    auto_dismiss: str | None,
    phase: str | None,
    dap_concurrency: int | None,
    ai_catalog_item_consumer_id: int | None,
    dry_run: bool | None,
    verbose: bool,
) -> None:
    """gitlab-dap-vuln-orchestrator — drive DAP foundational flows over a vuln report."""
    cfg = load_config(config_path)
    # Layered overrides per SPEC §7 (CLI > env > file > default).
    if gitlab_host:
        cfg.gitlab_host = gitlab_host
    elif os.environ.get("GITLAB_HOST"):
        cfg.gitlab_host = os.environ["GITLAB_HOST"]
    if project:
        cfg.project = project
    elif os.environ.get("PROJECT"):
        cfg.project = os.environ["PROJECT"]
    if max_vulns is not None:
        cfg.max_vulns = max_vulns
    elif os.environ.get("MAX_VULNS"):
        cfg.max_vulns = int(os.environ["MAX_VULNS"])
    if severity:
        cfg.severity = [s.strip() for s in severity.split(",") if s.strip()]
    if report_types:
        cfg.report_types = [r.strip() for r in report_types.split(",") if r.strip()]
    if auto_dismiss:
        cfg.auto_dismiss = auto_dismiss
    if phase:
        cfg.phase = phase
        if phase == "all":
            click.echo(
                "Warning: --phase all is partial in v0.2.0-alpha1; only the "
                "fp-only filter runs. M6 will fan select() across all phases.",
                err=True,
            )
    if dap_concurrency is not None:
        cfg.max_concurrent_flows = dap_concurrency
    elif os.environ.get("DAP_CONCURRENCY"):
        cfg.max_concurrent_flows = int(os.environ["DAP_CONCURRENCY"])
    if dry_run is not None:
        cfg.dry_run = dry_run
    elif os.environ.get("DRY_RUN", "").lower() in ("1", "true", "yes"):
        cfg.dry_run = True
    if ai_catalog_item_consumer_id is not None:
        cfg.ai_catalog_item_consumer_id = ai_catalog_item_consumer_id
    elif os.environ.get("AI_CATALOG_ITEM_CONSUMER_ID"):
        # Wrap in try/except for SPEC §4 exit-5 contract parity
        # (per appsec finding M8 #2). Click's `type=int` handles the
        # CLI path; the env var path needs the same hygiene.
        env_val = os.environ["AI_CATALOG_ITEM_CONSUMER_ID"]
        try:
            cfg.ai_catalog_item_consumer_id = int(env_val)
        except ValueError:
            click.echo(
                f"Configuration error: AI_CATALOG_ITEM_CONSUMER_ID={env_val!r} "
                "is not a valid integer.",
                err=True,
            )
            sys.exit(5)

    log_level = "DEBUG" if verbose else os.environ.get("LOG_LEVEL", cfg.log_level)
    _configure_logging(log_level)

    ctx.ensure_object(dict)
    ctx.obj["config"] = cfg


@cli.command("run")
@click.pass_context
def run_command(ctx: click.Context) -> None:
    """Run the full SELECT → TRIAGE → PARTITION → RESOLVE → VALIDATE → REPORT pipeline.

    WARNING: this command mutates GitLab state (dismisses vulns, creates issues).
    Run against a fork first if unsure. The no-mutation dry-run mode is a v0.2
    deliverable (V0.2-PUNCHLIST #8).
    """
    cfg: Config = ctx.obj["config"]

    try:
        oc = _build_context(cfg)
    except ValueError as exc:
        click.echo(f"Configuration error: {exc}", err=True)
        sys.exit(5)
    except AuthError as exc:
        click.echo(f"Auth error during version probe: {exc}", err=True)
        sys.exit(3)
    except ConnectivityError as exc:
        click.echo(f"Connectivity error during version probe: {exc}", err=True)
        sys.exit(4)
    except requests.exceptions.RequestException as exc:
        click.echo(f"Connectivity error: {exc}", err=True)
        sys.exit(4)

    orch = Orchestrator(oc)
    output_dir = Path(cfg.output_dir)
    try:
        record = orch.run()
    except AuthError as exc:
        click.echo(f"Auth error: {exc}", err=True)
        sys.exit(3)
    except ConnectivityError as exc:
        click.echo(f"Connectivity error: {exc}", err=True)
        sys.exit(4)
    except Exception as exc:
        LOG.exception("orchestrator failed unexpectedly: %s", exc)
        stub = RunRecord(
            run_id=_make_run_id(),
            project_path=cfg.project,
            version=oc.version,
            vulns=[],
            triage=[],
            decisions=[],
            outcomes=[],
            validations=[],
        )
        _write_reports(stub, output_dir, cfg.formats)
        sys.exit(6)

    written = _write_reports(record, output_dir, cfg.formats)

    # Reviewer-SecOps finding #2: surface *_FAILED_PERMISSION outcomes prominently
    # on stderr so the operator does not have to grep the JSON summary or
    # run-report. Alpha4 (2026-05-16): also surface *_FAILED_UNKNOWN outcomes
    # so non-permission transient failures (network, schema drift) don't
    # silently hide behind the permission-shape warning.
    permission_failure_kinds = (
        "DISMISS_FAILED_PERMISSION",
        "CONFIRM_FAILED_PERMISSION",
        "RESOLVE_FAILED_PERMISSION",
    )
    unknown_failure_kinds = (
        "DISMISS_FAILED_UNKNOWN",
        "CONFIRM_FAILED_UNKNOWN",
        "RESOLVE_FAILED_UNKNOWN",
    )
    for fk in permission_failure_kinds:
        count = sum(1 for o in record.outcomes if o.kind.value == fk)
        if count > 0:
            click.echo(
                f"WARNING: {count} vuln(s) hit {fk} — the PAT user likely "
                "lacks Maintainer+ / admin (see DAP-AUTH-CONSTRAINTS.md §3.8.1).",
                err=True,
            )
    for fk in unknown_failure_kinds:
        count = sum(1 for o in record.outcomes if o.kind.value == fk)
        if count > 0:
            click.echo(
                f"WARNING: {count} vuln(s) hit {fk} — non-permission error "
                "(network, timeout, schema drift, or other transient failure). "
                "Inspect runs/<run_id>/run-report.json outcomes[].error for details.",
                err=True,
            )

    summary = {
        "run_id": record.run_id,
        "project": record.project_path,
        "version": record.version.raw,
        "selected": len(record.vulns),
        "outcomes": [o.kind.value for o in record.outcomes],
        "report_paths": {k: str(v) for k, v in written.items()},
    }
    click.echo(json.dumps(summary))

    sys.exit(_exit_code_for_record(record))


def main() -> None:
    """Entry point for `python -m gitlab_dap_vuln_orchestrator` and the console_script."""
    cli(obj={})


if __name__ == "__main__":
    main()
