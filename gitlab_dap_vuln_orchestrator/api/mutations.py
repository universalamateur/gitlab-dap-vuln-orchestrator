"""GraphQL mutation strings.

v0.2 M3 ships the per-vuln state-transition mutations (`vulnerabilityConfirm`,
`vulnerabilityDismiss`, `vulnerabilityResolve`) — verified live on both
`fixture-instance` (18.10.5) and `fixture-instance` (18.11.2) 2026-05-11. See E3-E6 in
`docs/dap-claim-experiments.md`. All three require `:admin_vulnerability`
which on the trial tenant means Maintainer+ or instance admin (Developer
empirically denied — see DAP-AUTH-CONSTRAINTS.md §3.8.1).

v0.2.0-alpha2 M4 (V0.2-PUNCHLIST §23) dropped the legacy v0.1.x bulk
mutations `vulnerabilitiesDismiss` + `vulnerabilitiesCreateIssue` +
`vulnerabilityIssueLinkCreate` once the one-issue-per-vuln state machine
landed. The vuln↔issue link surface moved to `api/issues.py` as a
single-vuln helper used right after `vulnerabilityConfirm` succeeds.
"""

# v0.2 M3 — per-vuln state-transition mutations.
#
# Each takes a single GID (no bulk variant; the orchestrator chunks per-vuln
# calls in `stages/resolve.py`). All three return the post-mutation
# `state` (so the validator can re-query without an extra round-trip) plus
# the `errors` array (empty on success; populated on permission denial per
# E6's documented shape).

CONFIRM_VULN = """
mutation ConfirmVuln($id: VulnerabilityID!, $comment: String!) {
  vulnerabilityConfirm(input: { id: $id, comment: $comment }) {
    vulnerability { id state confirmedAt }
    errors
  }
}
"""

DISMISS_VULN_FP = """
mutation DismissVulnFP($id: VulnerabilityID!, $comment: String!) {
  vulnerabilityDismiss(input: {
    id: $id
    dismissalReason: FALSE_POSITIVE
    comment: $comment
  }) {
    vulnerability { id state dismissalReason dismissedAt }
    errors
  }
}
"""

RESOLVE_VULN = """
mutation ResolveVuln($id: VulnerabilityID!, $comment: String!) {
  vulnerabilityResolve(input: { id: $id, comment: $comment }) {
    vulnerability { id state resolvedAt }
    errors
  }
}
"""
