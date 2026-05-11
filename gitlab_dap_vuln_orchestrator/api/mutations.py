"""GraphQL mutation strings.

vulnerabilitiesDismiss + vulnerabilitiesCreateIssue are bulk-capable (≤100 IDs).
Verified via live introspection on gitlab.com 2026-05-09.

v0.2 M3: the per-vuln state-transition mutations (`vulnerabilityConfirm`,
`vulnerabilityDismiss`, `vulnerabilityResolve`) verified live on both
`fixture-instance` (18.10.5) and `fixture-instance` (18.11.2) 2026-05-11. See E3-E6 in
`docs/dap-claim-experiments.md`. All three require `:admin_vulnerability`
which on the trial tenant means Maintainer+ or instance admin (Developer
empirically denied — see DAP-AUTH-CONSTRAINTS.md §3.8.1).
"""

DISMISS_VULNS_BULK = """
mutation DismissVulns(
  $ids: [VulnerabilityID!]!,
  $reason: VulnerabilityDismissalReason!,
  $comment: String!
) {
  vulnerabilitiesDismiss(input: {
    vulnerabilityIds: $ids
    dismissalReason: $reason
    comment: $comment
  }) {
    vulnerabilities { id state dismissalReason }
    errors
  }
}
"""

CREATE_ISSUE_FROM_VULNS = """
mutation CreateIssueFromVulns($projectId: ProjectID!, $ids: [VulnerabilityID!]!) {
  vulnerabilitiesCreateIssue(input: {
    project: $projectId
    vulnerabilityIds: $ids
  }) {
    issue { id iid webUrl title }
    errors
  }
}
"""

# v0.2: used only when SPEC §9 [VERIFY] #1 returns linkType=RELATED from
# vulnerabilitiesCreateIssue, in which case Stage 4 must follow up with this
# mutation to set CREATED for sidebar parity. Pre-trial smoke (2026-05-10)
# resolves the [VERIFY]; if RELATED, the orchestrator will start using this
# in v0.1.x. Until then it is intentional dead code, not scaffolding.
LINK_ISSUE_TO_VULNS = """
mutation LinkIssueToVulns($issueId: IssueID!, $ids: [VulnerabilityID!]!) {
  vulnerabilityIssueLinkCreate(input: {
    issueId: $issueId
    vulnerabilityIds: $ids
  }) {
    issueLinks { id linkType issue { iid webUrl } }
    errors
  }
}
"""

# v0.2 M3 — per-vuln state-transition mutations.
#
# Each takes a single GID (no bulk variant; the orchestrator chunks per-vuln
# calls in `orchestrator.py::resolve`). All three return the post-mutation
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
