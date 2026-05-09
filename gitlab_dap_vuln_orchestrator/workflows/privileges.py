"""Named permission sets for the GitLab Duo workflow client."""
from __future__ import annotations

# Canonical AgentPrivileges enum (DWS workflow.rb).
# IMPORTANT: every privilege int implies a tool-set the agent can invoke.
# Adding a privilege expands the agent's capability surface. Read each
# description before changing the default set.
READ_WRITE_FILES = 1   # Local filesystem read/write (ReadFile, WriteFile, EditFile, Mkdir, …)
READ_ONLY_GITLAB = 2   # Read-only GitLab API: ListVulnerabilities, GetVulnerabilityDetails,
                       # EvaluateVulnerabilityFalsePositiveStatus, repo file reads, MR/issue/epic
                       # reads, security findings, audit events, GLQL.
READ_WRITE_GITLAB = 3  # Write to GitLab APIs: DismissVulnerability, ConfirmVulnerability,
                       # UpdateVulnerabilitySeverity, PostSastFpAnalysisToGitlab, CreateIssue,
                       # CreateMergeRequest, CreateCommit, CreateBranch, LinkVulnerabilityTo*.
                       # **Re-exports all of READ_ONLY_GITLAB.**
RUN_COMMANDS = 4       # Run arbitrary shell commands (RunCommand). Broad scope.
USE_GIT = 5            # Git CLI commands (commit, push, …). Broad scope.
RUN_MCP_TOOLS = 6      # Execute MCP-server tools (set at runtime).
START_FLOWS = 7        # Start foundational flows from chat (StartFlow). Added 2026-04-27.

# DWS upstream default (workflow.rb DEFAULT_PRIVILEGES) is [1,2,3,4,5,6] —
# everything except START_FLOWS.

_SETS: dict[str, list[int]] = {
    # Historical default. Includes command and Git permissions.
    "standard": [
        READ_WRITE_FILES,
        READ_ONLY_GITLAB,
        READ_WRITE_GITLAB,
        RUN_COMMANDS,
        USE_GIT,
    ],
    # `least_privilege` is the theoretical minimum for sast_fp_detection/v1
    # based on the DWS tool-registry mapping: vulnerability reads live in
    # READ_ONLY_GITLAB; the FP-posting + dismissal tools live in
    # READ_WRITE_GITLAB. **NOT YET SMOKE-TESTED** — operators must validate
    # against the target instance before flipping the default. Tracked in
    # V0.2-PUNCHLIST.md item #6 for empirical confirmation.
    "least_privilege": [
        READ_ONLY_GITLAB,
        READ_WRITE_GITLAB,
    ],
}


def resolve(name: str) -> list[int]:
    """Map a named privilege set to the integer list the DAP API expects.

    Raises ValueError on unknown names.
    """
    if name not in _SETS:
        raise ValueError(f"unknown agent_privileges_set: {name!r} (known: {list(_SETS)})")
    return list(_SETS[name])
