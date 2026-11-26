#!/usr/bin/env python3
"""Run the orchestrator across a wave of projects defined by projects.yml.

Reads a wave definition (see examples/projects.yml for schema), loops
each project entry, invokes the orchestrator (pip OR docker runtime),
captures per-project exit codes + run-ids, prints a console summary,
and persists wave-level state to runs/<wave_id>/wave-results.json.

Per-project attestation propagation
-----------------------------------
When a wave entry (or the wave defaults) carries an `auto_dismiss_fp`
block, the wrapper materializes a per-project YAML config under
`<runs_dir>/<wave_id>/wave-config-<slug>.yml` and passes it to the
child orchestrator with `--config <path>`. This is the only safe way
to propagate the SoX/SOC2 attestation gate — the orchestrator runs
its Separation-of-Duties check at config load (see
gitlab_dap_vuln_orchestrator/cli.py::_build_context). Bypassing
`--config` would silently downgrade attested-mode waves to mode=never.

Wave-level state
----------------
After every wave the wrapper writes `<runs_dir>/<wave_id>/wave-results.json`
with `wrapper_version`, `wave_id`, `gitlab_host`, `actor` (PAT user
identity from `/api/v4/user`), `started_at_utc`, `completed_at_utc`,
and `projects[]` (per-project path / exit_code / summary). The same
file is also written from a `finally` block on SIGINT / SIGTERM /
exception so partial state survives an operator abort.

`--retry-only` reads the most recent such file and re-runs only the
projects whose prior exit code was non-zero. Refuses across
wrapper-version major changes.

Concurrency cap
---------------
`--parallel N` runs N concurrent project workers. The orchestrator's
default `dap_concurrency=3` means effective concurrency =
`parallel * 3`. To stay within typical GitLab API rate budgets
(600 req/min per user), the wrapper refuses `--parallel > 2` unless
`--i-understand-rate-limits` is passed. mode=attested waves are
recommended at `--parallel 1` (OWASP LLM08 blast-radius framing).

Path-safety
-----------
`--runs-dir` is resolved via `Path.resolve()` (follows symlinks) and
rejected if it sits under `/etc /usr /var /bin /sbin /boot` or is the
root. Per-project slugs use a positive allowlist (`[A-Za-z0-9._-]`)
with a 120-char cap to defend against `..` / NUL / leading-`-`
attacks on the materialized config filename.

Single-project-per-run() is preserved — the orchestrator's contract is
unchanged. This wrapper just composes the loop externally.

Usage:
    # First — preview the wave without state changes
    GL_PAT='glpat-...' python examples/orchestrate-wave.py my-wave.yml --dry-run

    # Then — execute live
    GL_PAT='glpat-...' python examples/orchestrate-wave.py my-wave.yml

    # Parallel execution (N concurrent projects; default cap N=2)
    GL_PAT='glpat-...' python examples/orchestrate-wave.py my-wave.yml --parallel 2

    # Re-run only the projects that failed on the last wave
    GL_PAT='glpat-...' python examples/orchestrate-wave.py my-wave.yml --retry-only

Exit codes are aggregated: 0 if every project ran cleanly, otherwise
the max per-project exit code. Per-project exit codes + the last 20
lines of stderr (on failures) are printed in the summary.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import requests
import yaml

# Wrapper schema version: bumped when wave-results.json shape changes in a
# way that breaks --retry-only across versions. `--retry-only` refuses to
# read a wave-results.json whose major version differs.
WAVE_WRAPPER_VERSION = "0.2.0a8"
_WAVE_WRAPPER_MAJOR = "0.2"

# Refuse --runs-dir resolving under these system paths.
_FORBIDDEN_RUNS_DIR_PREFIXES = (
    "/etc", "/usr", "/var", "/bin", "/sbin", "/boot", "/lib", "/lib64",
    "/sys", "/proc", "/dev", "/root",
)

# Default concurrency cap: --parallel x dap_concurrency (3) <= 6.
_DEFAULT_PARALLEL_CAP = 2

# How many consecutive auth-failure (exit code 3) projects trigger a
# circuit-break before the wave aborts. PAT-revoked-mid-wave detection.
_CONSECUTIVE_AUTH_FAIL_THRESHOLD = 3

_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass
class ProjectEntry:
    path: str
    severity: list[str]
    max_vulns: int
    phase: str
    ai_catalog_item_consumer_id: int | None
    auto_dismiss_fp: dict | None


def _load_wave(path: str) -> dict:
    with open(path) as fp:
        return yaml.safe_load(fp)


def _merge_defaults(defaults: dict, entry: dict) -> ProjectEntry:
    """Per-project entry inherits from wave defaults; keys in entry override.

    `auto_dismiss_fp` is deep-merged when both the wave default and the
    entry supply blocks (entry keys win). A per-project `attestation_ref`
    override lets an operator point an FCA-regulated wave at a per-project
    change-management ticket while keeping the rest of the attestation
    block uniform across the wave.
    """
    merged_top: dict = dict(defaults)
    merged_top.update({k: v for k, v in entry.items() if k != "path"})

    auto_dismiss_default = (defaults.get("auto_dismiss_fp") or {}) if isinstance(
        defaults.get("auto_dismiss_fp"), dict
    ) else {}
    auto_dismiss_entry = (entry.get("auto_dismiss_fp") or {}) if isinstance(
        entry.get("auto_dismiss_fp"), dict
    ) else {}
    auto_dismiss_merged: dict | None
    if auto_dismiss_default or auto_dismiss_entry:
        auto_dismiss_merged = {**auto_dismiss_default, **auto_dismiss_entry}
    else:
        auto_dismiss_merged = None

    return ProjectEntry(
        path=entry["path"],
        severity=merged_top.get("severity", ["critical", "high"]),
        max_vulns=int(merged_top.get("max_vulns", 50)),
        phase=merged_top.get("phase", "fp-only"),
        ai_catalog_item_consumer_id=merged_top.get("ai_catalog_item_consumer_id"),
        auto_dismiss_fp=auto_dismiss_merged,
    )


def _slugify(project_path: str) -> str:
    """Project path -> filesystem-safe slug using a positive allowlist.

    Allows only `[A-Za-z0-9._-]`; strips leading `-` (to avoid argparse-
    confusable filenames); caps length at 120 chars. Defends against `..`,
    NUL, shell-meaningful chars, and leading-dash injection if the slug is
    ever interpolated without a flag separator.
    """
    s = _SLUG_RE.sub("-", project_path).lstrip("-")
    return s[:120] or "unnamed"


def _validate_runs_dir(raw: str) -> Path:
    """Resolve --runs-dir + refuse system paths + symlink-traversal.

    Checks BOTH the pre-resolved input and the post-resolve path against the
    forbidden-prefix list, so a macOS symlink (`/etc` → `/private/etc`) or an
    operator-supplied symlink can't bypass the guard.
    """
    raw_abs = str(Path(raw).expanduser().absolute())
    resolved = Path(raw).expanduser().resolve(strict=False)
    str_path = str(resolved)
    if resolved == Path(resolved.anchor):
        raise SystemExit(
            f"error: --runs-dir resolves to filesystem root ({str_path!r}); refusing."
        )
    for candidate in (raw_abs, str_path):
        for prefix in _FORBIDDEN_RUNS_DIR_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                raise SystemExit(
                    f"error: --runs-dir resolves under system path {prefix!r} "
                    f"({candidate!r}); refusing. Choose a workspace-local path."
                )
    return resolved


def _materialize_config(
    entry: ProjectEntry, wave_dir: Path, in_container_dir: str | None = None
) -> tuple[str | None, str | None]:
    """Write a per-project orchestrator YAML config carrying the auto_dismiss_fp block.

    Returns (host_path, container_path). Both are None if the entry has no
    auto_dismiss_fp block (no per-project config needed; CLI flags suffice).

    `container_path` is what the orchestrator will read inside the docker
    container when runtime=docker (the wave_dir is bind-mounted to /app/runs).
    For runtime=pip the container_path is the same as host_path.

    The materialized file is chmod 0600 so the embedded attestation_ref +
    attested_by identifiers remain operator-readable only — even on
    shared-host workstations with permissive umask.
    """
    if not entry.auto_dismiss_fp:
        return None, None
    wave_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(wave_dir, 0o700)
    slug = _slugify(entry.path)
    fname = f"wave-config-{slug}.yml"
    host_path = wave_dir / fname
    # Schema nests under `partition:` to match
    # gitlab_dap_vuln_orchestrator/config.py::_apply (see tests/round-trip
    # coverage for the contract).
    config_doc = {"partition": {"auto_dismiss_fp": dict(entry.auto_dismiss_fp)}}
    with host_path.open("w") as fp:
        yaml.safe_dump(config_doc, fp, default_flow_style=False, sort_keys=False)
    with contextlib.suppress(OSError):
        os.chmod(host_path, 0o600)
    container_path = (
        f"{in_container_dir}/{wave_dir.name}/{fname}"
        if in_container_dir
        else str(host_path)
    )
    return str(host_path), container_path


def _build_pip_command(
    host: str, entry: ProjectEntry, dry_run: bool, config_path: str | None
) -> list[str]:
    # Use sys.executable so the wrapper invokes the SAME Python interpreter
    # it is running under. Avoids the trap where the operator installed via
    # `pip install -e .` into a virtualenv but never activated it — bare
    # `python` then fails to resolve. Caught by the v0.2.0-rc1 integration check
    # on fixture-instance 2026-05-17.
    cmd: list[str] = [sys.executable, "-m", "gitlab_dap_vuln_orchestrator"]
    if config_path:
        cmd += ["--config", config_path]
    cmd += [
        "--gitlab-host", host,
        "--project", entry.path,
        "--severity", ",".join(entry.severity),
        "--max-vulns", str(entry.max_vulns),
        "--phase", entry.phase,
    ]
    if entry.ai_catalog_item_consumer_id is not None:
        cmd += ["--ai-catalog-item-consumer-id", str(entry.ai_catalog_item_consumer_id)]
    if dry_run:
        cmd += ["--dry-run"]
    cmd += ["run"]
    return cmd


def _build_docker_command(
    image: str,
    host: str,
    entry: ProjectEntry,
    dry_run: bool,
    runs_dir: str,
    container_config_path: str | None,
) -> list[str]:
    cmd: list[str] = [
        "docker", "run", "--rm",
        "-e", "GL_PAT",
        "-v", f"{runs_dir}:/app/runs",
        image,
    ]
    if container_config_path:
        cmd += ["--config", container_config_path]
    cmd += [
        "--gitlab-host", host,
        "--project", entry.path,
        "--severity", ",".join(entry.severity),
        "--max-vulns", str(entry.max_vulns),
        "--phase", entry.phase,
    ]
    if entry.ai_catalog_item_consumer_id is not None:
        cmd += ["--ai-catalog-item-consumer-id", str(entry.ai_catalog_item_consumer_id)]
    if dry_run:
        cmd += ["--dry-run"]
    cmd += ["run"]
    return cmd


def _resolve_actor(host: str, token: str) -> tuple[str | None, int | None]:
    """Best-effort `/api/v4/user` lookup so the wave-level audit record
    carries the executor identity. Returns (username, id) on success;
    (None, None) if the lookup fails (warns to stderr)."""
    try:
        resp = requests.get(
            f"{host.rstrip('/')}/api/v4/user",
            headers={"PRIVATE-TOKEN": token},
            timeout=10,
        )
        resp.raise_for_status()
        body = resp.json()
        return body.get("username") or body.get("name"), body.get("id")
    except Exception as exc:
        print(f"warning: could not resolve PAT user identity: {exc}", file=sys.stderr)
        return None, None


def _run_one(
    runtime: str,
    image: str,
    host: str,
    entry: ProjectEntry,
    dry_run: bool,
    runs_dir: str,
    wave_dir: Path,
) -> tuple[ProjectEntry, int, str, str]:
    in_container_dir = "/app/runs" if runtime == "docker" else None
    host_cfg, container_cfg = _materialize_config(entry, wave_dir, in_container_dir)
    if runtime == "docker":
        cmd = _build_docker_command(
            image, host, entry, dry_run, runs_dir, container_cfg
        )
    else:
        cmd = _build_pip_command(host, entry, dry_run, host_cfg)
    print(f"  [{entry.path}] $ {' '.join(shlex.quote(c) for c in cmd)}", flush=True)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        return entry, 127, "", f"command not found: {exc}"
    last_line = proc.stdout.strip().split("\n")[-1] if proc.stdout.strip() else ""
    return entry, proc.returncode, last_line, proc.stderr


def _project_record(entry: ProjectEntry, code: int, summary_line: str) -> dict:
    """Per-project row for wave-results.json.

    Promotes `run_id` (and `report_paths.json` if present) from the per-project
    stdout summary JSON to first-class fields so a SOC can pivot
    wave → run → per-vuln-audit-comment without parsing the embedded JSON
    (secops finding alpha8 #3).
    """
    row: dict = {"project": entry.path, "exit_code": code, "summary": summary_line}
    if summary_line and summary_line.startswith("{"):
        try:
            parsed = json.loads(summary_line)
        except json.JSONDecodeError:
            return row
        if isinstance(parsed, dict):
            run_id = parsed.get("run_id")
            if isinstance(run_id, str):
                row["run_id"] = run_id
            report_paths = parsed.get("report_paths")
            if isinstance(report_paths, dict) and isinstance(report_paths.get("json"), str):
                row["run_report_json"] = report_paths["json"]
    return row


def _write_wave_results(
    wave_dir: Path,
    *,
    wave_id: str,
    host: str,
    actor: str | None,
    actor_id: int | None,
    started_at_utc: str,
    runtime: str,
    dry_run: bool,
    results: list[tuple[ProjectEntry, int, str, str]],
    aborted_reason: str | None = None,
) -> None:
    """Persist wave-level results. Mirrors the orchestrator's chmod 0700
    + 0600 pattern so the file inherits the same access controls as the
    per-vuln run-reports."""
    try:
        wave_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(wave_dir, 0o700)
        path = wave_dir / "wave-results.json"
        path.write_text(
            json.dumps(
                {
                    "wrapper_version": WAVE_WRAPPER_VERSION,
                    "wave_id": wave_id,
                    "gitlab_host": host,
                    "actor": actor,
                    "actor_id": actor_id,
                    "started_at_utc": started_at_utc,
                    "completed_at_utc": datetime.now(UTC).isoformat(),
                    "runtime": runtime,
                    "dry_run": dry_run,
                    "aborted_reason": aborted_reason,
                    "projects": [
                        _project_record(e, code, last)
                        for e, code, last, _ in results
                    ],
                },
                indent=2,
            )
        )
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    except OSError as exc:
        print(f"warning: could not persist wave-results.json: {exc}", file=sys.stderr)


def _summarize(
    results: list[tuple[ProjectEntry, int, str, str]],
    aborted_reason: str | None,
) -> int:
    print("\n=== Wave summary ===")
    worst = 0
    for entry, code, last, stderr in results:
        status = "OK " if code == 0 else f"EXIT {code}"
        print(f"  {status}  {entry.path}")
        if last and last.startswith("{"):
            print(f"            {last}")
        if code != 0 and stderr:
            tail = stderr.strip().split("\n")[-20:]
            for ln in tail:
                print(f"            stderr: {ln}")
        worst = max(worst, code)
    if aborted_reason:
        print(f"\nWAVE ABORTED: {aborted_reason}", file=sys.stderr)
        worst = max(worst, 1)
    return worst


def _find_latest_wave(runs_root: Path) -> Path | None:
    if not runs_root.is_dir():
        return None
    candidates = [
        d for d in runs_root.iterdir()
        if d.is_dir() and d.name.startswith("wave-") and (d / "wave-results.json").is_file()
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda p: (p / "wave-results.json").stat().st_mtime, reverse=True)
    return candidates[0]


def _filter_to_retries(entries: list[ProjectEntry], runs_root: Path) -> list[ProjectEntry]:
    """Read the most-recent wave-results.json + keep only projects that failed last.

    Refuses to operate across mismatched wrapper-major versions so a future-
    schema results file cannot silently degrade `--retry-only` into a full-
    wave run.
    """
    latest = _find_latest_wave(runs_root)
    if latest is None:
        print(
            "warning: --retry-only requested but no prior wave-results.json found; "
            "running the full wave.",
            file=sys.stderr,
        )
        return entries
    try:
        data = json.loads((latest / "wave-results.json").read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"warning: could not read {latest}/wave-results.json: {exc}", file=sys.stderr)
        return entries
    if not isinstance(data, dict):
        print(
            f"warning: {latest}/wave-results.json is not a JSON object; ignoring.",
            file=sys.stderr,
        )
        return entries
    seen_version = str(data.get("wrapper_version") or "")
    if not seen_version.startswith(_WAVE_WRAPPER_MAJOR + "."):
        print(
            f"error: --retry-only refusing to replay {latest.name}: "
            f"wave-results.json wrapper_version={seen_version!r} "
            f"is not compatible with this wrapper {_WAVE_WRAPPER_MAJOR}.x.",
            file=sys.stderr,
        )
        raise SystemExit(5)
    raw_projects = data.get("projects") or []
    if not isinstance(raw_projects, list):
        print(
            f"warning: {latest.name} projects field is not a list; ignoring.",
            file=sys.stderr,
        )
        return entries
    failed_paths: set[str] = set()
    for row in raw_projects:
        if not isinstance(row, dict):
            continue
        path = row.get("project")
        if not isinstance(path, str):
            continue
        if int(row.get("exit_code") or 0) != 0:
            failed_paths.add(path)
    if not failed_paths:
        print(
            f"--retry-only: previous wave ({latest.name}) had zero failures. Nothing to retry.",
            file=sys.stderr,
        )
        return []
    kept = [e for e in entries if e.path in failed_paths]
    print(
        f"--retry-only: replaying {len(kept)} of {len(entries)} projects "
        f"(failed in {latest.name}).",
        file=sys.stderr,
    )
    return kept


def _validate_parallel(parallel: int, override: bool, attested: bool) -> int:
    if parallel < 1:
        raise SystemExit("error: --parallel must be >= 1")
    if attested and parallel > 1 and not override:
        raise SystemExit(
            "error: --parallel > 1 with mode=attested in any project narrows "
            "the human-oversight blast radius (OWASP LLM08 framing). Pass "
            "--i-understand-rate-limits to override, or use --parallel 1."
        )
    if parallel > _DEFAULT_PARALLEL_CAP and not override:
        raise SystemExit(
            f"error: --parallel {parallel} x dap_concurrency 3 = "
            f"{parallel * 3} concurrent GraphQL pollers may exceed the "
            f"typical 600 req/min GitLab API budget. Pass "
            "--i-understand-rate-limits to override, or use "
            f"--parallel {_DEFAULT_PARALLEL_CAP}."
        )
    return parallel


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wave_yaml", help="Path to the wave definition (e.g. projects.yml)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Propagate --dry-run to every per-project invocation")
    parser.add_argument("--parallel", type=int, default=1,
                        help="Concurrent project workers (default: 1, sequential)")
    parser.add_argument("--runs-dir", default="runs",
                        help="Host directory to mount as /app/runs in docker mode")
    parser.add_argument("--retry-only", action="store_true",
                        help="Re-run only the projects that exited non-zero in the most "
                             "recent wave (read from <runs-dir>/wave-*/wave-results.json).")
    parser.add_argument("--i-understand-rate-limits", action="store_true",
                        help="Lift the --parallel cap (default 2) and the attested-mode "
                             "single-worker recommendation. Prefer sharding waves first.")
    args = parser.parse_args()

    token = os.environ.get("GL_PAT", "")
    if not token:
        print("error: GL_PAT env var is required (real-user PAT, scope=api, Maintainer+).",
              file=sys.stderr)
        return 5

    runs_root = _validate_runs_dir(args.runs_dir)

    wave = _load_wave(args.wave_yaml)
    runtime = wave.get("runtime", "pip")
    image = wave.get("docker_image", "")
    host = wave["gitlab_host"]
    defaults = wave.get("defaults") or {}

    entries = [_merge_defaults(defaults, p) for p in wave.get("projects", [])]
    if args.retry_only:
        entries = _filter_to_retries(entries, runs_root)
        if not entries:
            return 0

    attested = any(
        (e.auto_dismiss_fp or {}).get("mode") == "attested" for e in entries
    )
    parallel = _validate_parallel(args.parallel, args.i_understand_rate_limits, attested)

    wave_id = "wave-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    started_at_utc = datetime.now(UTC).isoformat()
    wave_dir = runs_root / wave_id

    actor, actor_id = _resolve_actor(host, token)

    print(
        f"Wave {wave_id}: {len(entries)} projects against {host} "
        f"(runtime={runtime}, dry-run={args.dry_run}, parallel={parallel}, "
        f"actor={actor or '<unknown>'})"
    )
    if runtime == "docker" and not image:
        print("error: docker_image is required when runtime: docker", file=sys.stderr)
        return 5
    if runtime == "docker":
        os.makedirs(str(runs_root), exist_ok=True)

    results: list[tuple[ProjectEntry, int, str, str]] = []
    aborted_reason: str | None = None
    started = time.monotonic()
    total = len(entries)

    def _emit_eta() -> None:
        """rc1.post2: ETA heartbeat after each completed project. Stopgap until
        v0.3 customer-runner ships a true async heartbeat. Wave 3-min/vuln
        latency observed on the rc1 integration check means the operator otherwise
        waits 25+ hours with no progress signal."""
        completed = len(results)
        elapsed = time.monotonic() - started
        if completed == 0 or total == 0:
            return
        avg = elapsed / completed
        remaining = max(0, total - completed)
        eta = remaining * avg
        print(
            f"  [wave {completed}/{total} done in {elapsed:.0f}s "
            f"avg={avg:.0f}s ETA={eta:.0f}s]",
            flush=True,
        )

    # SIGTERM trap so a kill-the-wrapper from a kubernetes scheduler / cron
    # promotes to KeyboardInterrupt and triggers the finally-block partial-
    # state write. SIGINT is already KeyboardInterrupt by default.
    def _on_sigterm(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt()

    prior_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)

    try:
        if parallel > 1:
            with ThreadPoolExecutor(max_workers=parallel) as pool:
                futs = {
                    pool.submit(
                        _run_one, runtime, image, host, e, args.dry_run,
                        str(runs_root), wave_dir,
                    ): e
                    for e in entries
                }
                consecutive_auth_fails = 0
                for fut in as_completed(futs):
                    results.append(fut.result())
                    _emit_eta()
                    code = results[-1][1]
                    consecutive_auth_fails = (
                        consecutive_auth_fails + 1 if code == 3 else 0
                    )
                    if consecutive_auth_fails >= _CONSECUTIVE_AUTH_FAIL_THRESHOLD:
                        aborted_reason = (
                            f"{_CONSECUTIVE_AUTH_FAIL_THRESHOLD} consecutive "
                            "auth failures (exit 3) — PAT likely revoked / "
                            "expired. Aborting remaining projects."
                        )
                        pool.shutdown(wait=False, cancel_futures=True)
                        break
        else:
            consecutive_auth_fails = 0
            for e in entries:
                result = _run_one(
                    runtime, image, host, e, args.dry_run, str(runs_root), wave_dir,
                )
                results.append(result)
                _emit_eta()
                code = result[1]
                consecutive_auth_fails = (
                    consecutive_auth_fails + 1 if code == 3 else 0
                )
                if consecutive_auth_fails >= _CONSECUTIVE_AUTH_FAIL_THRESHOLD:
                    aborted_reason = (
                        f"{_CONSECUTIVE_AUTH_FAIL_THRESHOLD} consecutive "
                        "auth failures (exit 3) — PAT likely revoked / "
                        "expired. Aborting remaining projects."
                    )
                    break
    except KeyboardInterrupt:
        aborted_reason = "operator interrupted (SIGINT / SIGTERM)"
    finally:
        signal.signal(signal.SIGTERM, prior_sigterm)
        elapsed = time.monotonic() - started
        print(f"\nWave duration: {elapsed:.1f}s")
        _write_wave_results(
            wave_dir,
            wave_id=wave_id,
            host=host,
            actor=actor,
            actor_id=actor_id,
            started_at_utc=started_at_utc,
            runtime=runtime,
            dry_run=args.dry_run,
            results=results,
            aborted_reason=aborted_reason,
        )

    return _summarize(results, aborted_reason)


if __name__ == "__main__":
    sys.exit(main())
