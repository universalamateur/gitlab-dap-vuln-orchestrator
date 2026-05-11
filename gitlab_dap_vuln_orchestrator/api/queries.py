"""GraphQL query strings.

One module-level constant per query so they're greppable and pinnable.

Schema notes (verified against `gitlab @ v18.10.5-ee` 2026-05-11):
- `Vulnerability` has no top-level `evidence` or `remediations` fields. The
  rich body lives under `Vulnerability.latestSecurityReportFinding` (experiment
  since 18.4) or via the `Vulnerability.details` resolver. M4's issue-body
  template will fetch from one of those — keeping it out of M1's SELECT query
  avoids pulling per-vuln payloads we do not need until remediation.
- `Vulnerability.aiWorkflows.nodes` is `[VulnerabilityTriggeredWorkflow]` with
  `{ workflowName, workflow { status } }` — the status is nested under the
  associated `Workflow`, not at the top level.
- M9 reporting will likely need `stateTransitions { comment fromState toState }`
  + `dismissalReason`; not yet in this query (would expand the per-vuln payload
  weight on tenants with thousands of vulns). Add when M9 lands.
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
    latestFlag {
      description
      confidenceScore
      status
      origin
    }
  }
}
"""

VULNERABILITIES_QUERY = """
query SASTVulns(
  $fullPath: ID!,
  $state: [VulnerabilityState!],
  $severity: [VulnerabilitySeverity!],
  $reportType: [VulnerabilityReportType!],
  $hasIssues: Boolean,
  $hasMergeRequest: Boolean,
  $first: Int!,
  $after: String
) {
  project(fullPath: $fullPath) {
    id
    vulnerabilities(
      state: $state
      severity: $severity
      reportType: $reportType
      hasIssues: $hasIssues
      hasMergeRequest: $hasMergeRequest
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
        resolvedOnDefaultBranch
        detectedAt
        webUrl
        description
        solution
        primaryIdentifier { externalType externalId name url }
        identifiers { externalType externalId name url }
        links { url name }
        scanner { name vendor externalId version }
        location {
          ... on VulnerabilityLocationSast {
            file startLine endLine
          }
        }
        latestFlag { origin status confidenceScore createdAt }
        aiWorkflows { nodes { workflowName workflow { status } } }
        issueLinks { nodes { id linkType issue { iid webUrl state } } }
        mergeRequests { nodes { iid webUrl state } }
      }
    }
  }
}
"""
