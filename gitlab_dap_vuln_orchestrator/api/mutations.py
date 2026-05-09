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
