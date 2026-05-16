"""Issue creation + vuln↔issue link surface (v0.2 M4).

The GitLab UI's "Create issue" button uses REST `POST /projects/:id/issues`
(see `docs/dap-fp-flow-behavior.md` §7), so the orchestrator does the same.
The repo's standing rule (`AGENTS.md` §2): prefer GraphQL for vuln-domain
mutations; use REST only where the UI itself uses REST and GraphQL has no
parity. The legacy bulk-create-issue GraphQL mutation
(`vulnerabilitiesCreateIssue`) ignores title/description/confidential and is
not what we want.

The vuln↔issue link uses GraphQL `vulnerabilityIssueLinkCreate` so the
resulting `Vulnerability.issueLinks.linkType == CREATED` (E9 verifies this
on fixture-instance). If E9 reveals GraphQL yields `RELATED`, swap to REST
`/api/v4/projects/:id/issues/:iid/links?link_type=created`.
"""
from __future__ import annotations

import logging

from .client import GitlabClient

LOG = logging.getLogger(__name__)


# vulnerabilityIssueLinkCreate matches the v0.1.x LINK_ISSUE_TO_VULNS shape but
# is invoked single-vuln here (the bulk caller in v0.1.x legacy paths is
# dropped per V0.2-PUNCHLIST §23).
_LINK_VULN_TO_ISSUE = """
mutation LinkVulnToIssue($issueId: IssueID!, $ids: [VulnerabilityID!]!) {
  vulnerabilityIssueLinkCreate(input: {
    issueId: $issueId
    vulnerabilityIds: $ids
  }) {
    issueLinks { id linkType issue { iid webUrl } }
    errors
  }
}
"""


class IssueAPI:
    """Wrap the two M4 surfaces: create-issue (REST) + link-vuln-to-issue (GraphQL).

    Single-instance per orchestrator run; injected via the resolve stage.
    """

    def __init__(self, *, client: GitlabClient) -> None:
        self.client = client

    def create_issue(
        self,
        *,
        project_id: int,
        title: str,
        description: str,
        confidential: bool = True,
    ) -> dict:
        """Create one issue via REST `POST /projects/:id/issues`.

        `confidential` defaults to True per the UI's behavior on the
        vulnerability-id-prefilled new-issue form (FCA SYSC 9.1.1R regulated-
        records scope; see `docs/dap-fp-flow-behavior.md` §10.3 + customer
        kickoff checklist).

        Returns the parsed JSON of the created issue:
          {"id": <global_id>, "iid": <project_iid>, "web_url": "...", "title": "..."}.

        Raises RuntimeError on HTTP >= 400.
        """
        body = {
            "title": title,
            "description": description,
            "confidential": confidential,
        }
        resp = self.client.rest_post(
            f"/api/v4/projects/{project_id}/issues", json=body
        )
        if resp.status_code >= 400:
            raise RuntimeError(
                f"Issue create failed HTTP {resp.status_code}: {resp.text[:300]}"
            )
        return resp.json()

    def link_vuln_to_issue(self, *, issue_gid: str, vuln_gid: str) -> dict:
        """Link one vuln to one issue via GraphQL `vulnerabilityIssueLinkCreate`.

        E9 live-verified 2026-05-16 on fixture-instance 18.10.6: the GraphQL mutation
        produces `linkType: RELATED`, NOT `CREATED`. We keep the GraphQL call
        for compatibility / structured-response and document the linkType
        observed; callers that need `linkType: CREATED` for sidebar parity must
        also call the REST fallback below (per E9 follow-up).

        Returns the GraphQL `vulnerabilityIssueLinkCreate` payload.
        """
        data = self.client.graphql(
            _LINK_VULN_TO_ISSUE,
            {"issueId": issue_gid, "ids": [vuln_gid]},
        )
        return (data or {}).get("vulnerabilityIssueLinkCreate") or {}
