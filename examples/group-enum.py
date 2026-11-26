#!/usr/bin/env python3
"""Recursively enumerate projects in a GitLab group + emit a wave projects.yml.

Walks `Group.projects(includeSubgroups: true)` via paginated GraphQL,
optionally filters to projects with at least one DETECTED vulnerability
of the requested report-type, and writes a projects.yml in the schema
that examples/orchestrate-wave.py consumes.

Usage:
    GL_PAT='glpat-...' python examples/group-enum.py \\
        --group your-top-level-group \\
        --gitlab-host https://your.gitlab.example.com \\
        --report-type SAST \\
        --has-detected \\
        > my-wave.yml

The script is read-only. No mutations, no state changes.

Hand-edit the output before running the wave — remove projects not
ready, add per-project overrides (severity / max_vulns /
ai_catalog_item_consumer_id / auto_dismiss_fp.attestation_ref), pick
the `runtime:` (pip vs docker).

Rate limiting
-------------
`--has-detected` issues one GraphQL request per enumerated project. To
stay within typical GitLab API budgets the script:

  * sleeps 0.1s between HAS_DETECTED requests (~10 req/s),
  * caps total projects at --max-projects (default 500),
  * refuses to exceed 1000 projects unless --i-understand-rate-limits
    is explicitly passed.

For larger groups, consider running in shards (split by parent
subgroup) or implementing a token-bucket — see
`duo-credit-control (rate_limit.py)` for the
canonical pattern. v0.3 may absorb this.
"""
from __future__ import annotations

import argparse
import os
import sys
import time

import requests
import yaml

_GROUP_PROJECTS_QUERY = """
query GroupProjects($fullPath: ID!, $after: String) {
  group(fullPath: $fullPath) {
    projects(includeSubgroups: true, first: 100, after: $after) {
      pageInfo { hasNextPage endCursor }
      nodes { fullPath archived }
    }
  }
}
"""

_HAS_DETECTED_QUERY = """
query HasDetected($fullPath: ID!, $reportType: [VulnerabilityReportType!]!) {
  project(fullPath: $fullPath) {
    vulnerabilities(state: [DETECTED], reportType: $reportType, first: 1) {
      nodes { id }
    }
  }
}
"""

_DEFAULT_IMAGE = "dap-vuln-orchestrator:local"

_HAS_DETECTED_SLEEP_SECONDS = 0.1
_HARD_RATE_LIMIT_CAP = 1000


def _graphql(host: str, token: str, query: str, variables: dict) -> dict:
    resp = requests.post(
        f"{host.rstrip('/')}/api/graphql",
        headers={"PRIVATE-TOKEN": token, "Content-Type": "application/json"},
        json={"query": query, "variables": variables},
        timeout=30,
    )
    resp.raise_for_status()
    body = resp.json()
    if body.get("errors"):
        raise RuntimeError(f"GraphQL errors: {body['errors']}")
    return body["data"]


def enumerate_projects(host: str, token: str, group_path: str) -> list[str]:
    """Walk the group's projects (including subgroups), return non-archived paths."""
    paths: list[str] = []
    cursor: str | None = None
    while True:
        data = _graphql(
            host, token, _GROUP_PROJECTS_QUERY,
            {"fullPath": group_path, "after": cursor},
        )
        connection = (data.get("group") or {}).get("projects") or {}
        for node in connection.get("nodes") or []:
            if not node.get("archived"):
                paths.append(node["fullPath"])
        page = connection.get("pageInfo") or {}
        if not page.get("hasNextPage"):
            break
        cursor = page.get("endCursor")
    return paths


def filter_has_detected(
    host: str, token: str, paths: list[str], report_type: str,
) -> list[str]:
    """Keep only projects with >= 1 DETECTED vuln of the requested report-type.

    Sleeps 0.1s between requests to stay within typical GitLab API rate
    budgets. For larger waves see the rate-limit guidance in the module
    docstring.
    """
    kept: list[str] = []
    for i, p in enumerate(paths):
        if i > 0:
            time.sleep(_HAS_DETECTED_SLEEP_SECONDS)
        try:
            data = _graphql(
                host, token, _HAS_DETECTED_QUERY,
                {"fullPath": p, "reportType": [report_type]},
            )
        except RuntimeError as exc:
            print(f"# skip {p}: {exc}", file=sys.stderr)
            continue
        nodes = (((data.get("project") or {}).get("vulnerabilities") or {}).get("nodes") or [])
        if nodes:
            kept.append(p)
    return kept


def emit_yaml(
    paths: list[str],
    host: str,
    runtime: str,
    severity: list[str],
    max_vulns: int,
    image: str,
) -> str:
    """Build a wave-YAML document. Project paths are emitted as quoted scalars
    via yaml.safe_dump so server-controlled values cannot inject YAML anchors
    or aliases into the downstream wave wrapper."""
    doc = {
        "runtime": runtime,
        "docker_image": image,
        "gitlab_host": host,
        "defaults": {
            "severity": list(severity),
            "max_vulns": int(max_vulns),
            "phase": "fp-only",
        },
        "projects": [{"path": p} for p in paths],
    }
    header = (
        "# Generated by examples/group-enum.py. Hand-edit before running.\n"
        "# Customer paths should live in operator gitignored notes, not in "
        "this repo.\n"
    )
    return header + yaml.safe_dump(doc, default_flow_style=False, sort_keys=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", required=True, help="Top-level group full path")
    parser.add_argument(
        "--gitlab-host", required=True,
        help="https://your.gitlab.example.com",
    )
    parser.add_argument(
        "--report-type", default="SAST",
        help="VulnerabilityReportType enum (default: SAST)",
    )
    parser.add_argument("--has-detected", action="store_true",
                        help="Filter to projects with >=1 DETECTED vuln of report-type")
    parser.add_argument("--runtime", default="pip", choices=["pip", "docker"],
                        help="Runtime selector emitted into projects.yml (default: pip)")
    parser.add_argument("--severity", default="critical,high",
                        help="Default severities (comma-separated; default: critical,high)")
    parser.add_argument("--max-vulns", type=int, default=50,
                        help="Default max-vulns per project (default: 50)")
    parser.add_argument("--max-projects", type=int, default=500,
                        help="Cap on emitted projects (default: 500). Hard ceiling at "
                             f"{_HARD_RATE_LIMIT_CAP} unless --i-understand-rate-limits.")
    parser.add_argument("--i-understand-rate-limits", action="store_true",
                        help="Override the hard ceiling for very large groups. Prefer "
                             "sharding by parent subgroup before raising this.")
    parser.add_argument("--docker-image", default=_DEFAULT_IMAGE,
                        help="Image tag emitted as docker_image (default is the local build tag).")
    args = parser.parse_args()

    token = os.environ.get("GL_PAT", "")
    if not token:
        print("error: GL_PAT env var is required", file=sys.stderr)
        return 5

    cap = args.max_projects
    if cap > _HARD_RATE_LIMIT_CAP and not args.i_understand_rate_limits:
        print(
            f"error: --max-projects={cap} exceeds the hard ceiling "
            f"{_HARD_RATE_LIMIT_CAP}. Pass --i-understand-rate-limits to override, "
            "but prefer sharding by parent subgroup.",
            file=sys.stderr,
        )
        return 5

    paths = enumerate_projects(args.gitlab_host, token, args.group)
    print(f"# enumerated {len(paths)} non-archived projects in {args.group}", file=sys.stderr)
    if args.has_detected:
        paths = filter_has_detected(args.gitlab_host, token, paths, args.report_type)
        print(f"# {len(paths)} have >=1 DETECTED {args.report_type} vuln", file=sys.stderr)

    if len(paths) > cap:
        print(
            f"# truncating from {len(paths)} → {cap} (raise --max-projects to widen)",
            file=sys.stderr,
        )
        paths = paths[:cap]

    severity = [s.strip().lower() for s in args.severity.split(",") if s.strip()]
    print(
        emit_yaml(
            paths, args.gitlab_host, args.runtime, severity, args.max_vulns,
            args.docker_image,
        ),
        end="",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
