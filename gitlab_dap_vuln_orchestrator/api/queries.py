"""GraphQL query strings.

One module-level constant per query so they're greppable and pinnable.
"""

VULN_STATE_QUERY = """
query VulnState($id: VulnerabilityID!) {
  vulnerability(id: $id) {
    id
    state
    resolvedAt
  }
}
"""

VULN_POLL_QUERY = """
query Poll($id: VulnerabilityID!) {
  vulnerability(id: $id) {
    id
    falsePositive
    aiReasoningText
  }
}
"""

VULNERABILITIES_QUERY = """
query SASTVulns(
  $fullPath: ID!,
  $severity: [VulnerabilitySeverity!],
  $reportType: [VulnerabilityReportType!],
  $first: Int!,
  $after: String
) {
  project(fullPath: $fullPath) {
    id
    vulnerabilities(
      state: [DETECTED]
      severity: $severity
      reportType: $reportType
      hasIssues: false
      hasMergeRequest: false
      first: $first
      after: $after
    ) {
      pageInfo { hasNextPage endCursor }
      nodes {
        id
        title
        severity
        state
        reportType
        falsePositive
        detectedAt
        webUrl
        primaryIdentifier { externalType externalId name url }
        identifiers { externalType externalId name url }
        scanner { name vendor externalId }
        location {
          ... on VulnerabilityLocationSast {
            file startLine endLine
          }
        }
        issueLinks { nodes { id linkType issue { iid webUrl state } } }
        mergeRequestLinks { nodes { mergeRequest { iid webUrl state } } }
      }
    }
  }
}
"""
