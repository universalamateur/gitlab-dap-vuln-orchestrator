# Orchestrator run 20000101T000000Z-00000000

> **[DRY RUN]** — this run skipped every state-mutating call (DAP trigger, vulnerabilityConfirm/Dismiss/Resolve, REST issue create, vulnerabilityIssueLinkCreate). The report records the findings read from GitLab and any simulated outcomes.

- **Project:** your-group/your-project
- **GitLab version:** 18.10.6 (self-managed)
- **Orchestrator version:** 0.2.0a8
- **Executor (PAT user):** fixture-operator (id=42)

## Counts
| Selected | Triaged | Auto-dismissed (FP) (auto_dismiss=never) | Confirmed | Issues created (M4) | Resolved | Deferred to human | Errored |
|---|---|---|---|---|---|---|---|
| 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |

## Per-vuln outcomes
| # | Severity | CWE | Vuln | Classification | Action | Artifact |
|---|---|---|---|---|---|---|
| 1 | CRITICAL | CWE-89 | [1](https://gitlab.example.com/your-group/your-project/-/security/vulnerabilities/1) | — | Human review | — |

## Issues created (one per vuln)

(none)

## FP-reasoning excerpts (sanitized)

> Per vuln, the first 500 chars of FP reasoning (length-capped + Markdown-escaped).
> Full text is preserved in run-report.json (see SPEC §3.6).

- **gid://gitlab/Vulnerability/1**: [DRY RUN - trigger skipped]

## Validation

(no validation records this run — typical for first-run on a new vuln pool)

## Errors

(none)
