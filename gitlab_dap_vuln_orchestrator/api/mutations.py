"""GraphQL mutation strings.

vulnerabilitiesDismiss + vulnerabilitiesCreateIssue are bulk-capable (≤100 IDs).
Verified via live introspection on gitlab.com 2026-05-09.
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
