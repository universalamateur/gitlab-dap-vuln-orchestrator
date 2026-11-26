# Audit ledger — reconstructing "what has happened" from GitLab state

> **Audience.** Customer security lead, compliance officer, or
> external auditor who needs to answer: "across the N projects we ran
> the orchestrator on this wave, what did it actually do?"

The orchestrator's authoritative record of every state-mutating action
lives **on each touched vulnerability in GitLab** — not in a separate
file, not in a database, not in a SaaS dashboard. This is intentional
(see [`statelessness-contract.md`](./statelessness-contract.md)) and
lets you retrieve successful state transitions through the GitLab API.
Use the run report alongside the server records for skipped or failed actions.

This page is a recipe book. Each section is a copy-pasteable GraphQL
or REST query an operator runs to derive a specific view of the audit
ledger.

## Trust model for the recipes

- **Write-side** (the orchestrator posting comments): every audit
  comment is run through Markdown structural-injection neutralization,
  Unicode bidi-override stripping, and PII redaction
  (`gitlab_dap_vuln_orchestrator/domain/sanitize.py`). Field values
  embedded by the orchestrator can be trusted at the write boundary.
- **Read-side** (the recipes below): treat the GitLab server response
  as untrusted input. A comment field can be `null`, a connection can
  return `nodes: []` or even `null` on certain edge cases. Every jq
  recipe below uses `?` null-traversal + anchored regex matches so
  malformed or attacker-controlled comment text (posted via the UI
  by some other token) cannot poison the audit view.
- **Forensic note**: comments posted via the GitLab UI by a different
  identity, on the same vulnerability, will appear in the same
  `stateTransitions.nodes` connection. The 5-field shape + anchored
  `^Action: ` prefix are how the recipes distinguish orchestrator
  output from manual transitions.

## The audit-record shape (what to expect)

Every `vulnerabilityConfirm` / `vulnerabilityDismiss` /
`vulnerabilityResolve` call by the orchestrator lands a 5-field
structured comment on the vulnerability, accessible via the
`Vulnerability.stateTransitions` GraphQL connection:

```
Action: <FP-DISMISS|CONFIRM|RESOLVE>
run_id=<orchestrator run uuid>
orchestrator=<semver>
attestation=<URL or ticket ref; "n/a" for non-attested mutations>
rationale=<sanitized + PII-redacted prose>
confidence=<0.000–1.000>   ← FP-DISMISS only; 6th field
```

This record describes a successful state transition. The `run_id` cross-references the operator's
`runs/<run_id>/run-report.json` artifact for the verbatim LLM
rationale (the audit comment carries a length-capped excerpt).

## Recipe 1 — "What did the orchestrator do on project X?"

The simplest query. Lists every orchestrator-authored state
transition on a single project's vulnerabilities, distinguished from
manual UI transitions by the anchored 5-field comment shape.

```bash
export GL_PAT='glpat-...'
PROJECT='your-group/your-project'
HOST='https://your.gitlab.example.com'

curl -sH "PRIVATE-TOKEN: $GL_PAT" \
    -H "Content-Type: application/json" \
    -X POST "$HOST/api/graphql" \
    -d "{\"query\":\"{ project(fullPath: \\\"$PROJECT\\\") { vulnerabilities(first: 100) { nodes { id state stateTransitions { nodes { fromState toState createdAt comment dismissalReason } } } } } }\"}" \
  | jq '[
        (.data.project.vulnerabilities.nodes // [])[]
        | select(((.stateTransitions.nodes // []) | length) > 0)
        | {
            vuln_id: .id,
            state,
            transitions: [
              (.stateTransitions.nodes // [])[]
              | select((.comment // "") | test("^Action: (FP-DISMISS|CONFIRM|RESOLVE)"))
            ]
          }
      ]'
```

Returns one entry per touched vulnerability + the orchestrator
transition history.

## Recipe 2 — "Which run_ids touched this project?"

Maps the project to operator-side run-reports.

```bash
curl -sH "PRIVATE-TOKEN: $GL_PAT" \
    -H "Content-Type: application/json" \
    -X POST "$HOST/api/graphql" \
    -d "{\"query\":\"{ project(fullPath: \\\"$PROJECT\\\") { vulnerabilities(first: 100) { nodes { stateTransitions { nodes { comment } } } } } }\"}" \
  | jq -r '[
        (.data.project.vulnerabilities.nodes // [])[].stateTransitions.nodes[]?.comment
        | select(. != null)
        | capture("run_id=(?<rid>[^\\n]+)").rid
      ] | unique[]'
```

Returns the distinct `run_id` values that have ever touched the
project. Cross-reference against your operator-archived
`runs/<run_id>/` directory.

## Recipe 3 — "Across the wave's N projects, count outcomes by action"

The cross-project rollup, no aggregate file required. Loop the
single-project query + aggregate with `sort | uniq -c` (no bash-4
associative arrays — compatible with default macOS bash 3.2).

```bash
projects=(
    "your-group/team-alpha/service-1"
    "your-group/team-alpha/service-2"
    "your-group/team-beta/api"
    # ... 30+ more
)

for p in "${projects[@]}"; do
  curl -sH "PRIVATE-TOKEN: $GL_PAT" \
      -H "Content-Type: application/json" \
      -X POST "$HOST/api/graphql" \
      -d "{\"query\":\"{ project(fullPath: \\\"$p\\\") { vulnerabilities(first: 100) { nodes { stateTransitions { nodes { comment } } } } } }\"}" \
    | jq -r '
        (.data.project.vulnerabilities.nodes // [])[].stateTransitions.nodes[]?.comment
        | select(. != null)
        | capture("^Action: (?<act>FP-DISMISS|CONFIRM|RESOLVE)").act
      '
done | sort | uniq -c
```

Returns:
```
   38 CONFIRM
    7 FP-DISMISS
    3 RESOLVE
```

## Recipe 4 — "Show me every audit comment posted by run_id X"

Operator just ran a wave and wants to see exactly what was written.

```bash
RUN_ID='20260516T120000Z-abc12345'

for p in "${projects[@]}"; do
  curl -sH "PRIVATE-TOKEN: $GL_PAT" \
      -H "Content-Type: application/json" \
      -X POST "$HOST/api/graphql" \
      -d "{\"query\":\"{ project(fullPath: \\\"$p\\\") { vulnerabilities(first: 100) { nodes { id webUrl stateTransitions { nodes { comment } } } } } }\"}" \
    | jq --arg rid "$RUN_ID" '[
          (.data.project.vulnerabilities.nodes // [])[]
          | {
              vuln_id: .id, webUrl,
              comments: [
                (.stateTransitions.nodes // [])[]?.comment
                | select(. != null)
                | select(contains("run_id=" + $rid))
              ]
            }
          | select((.comments | length) > 0)
        ]'
done
```

Returns the per-vuln audit comments authored by that run_id, with
the GitLab UI URL so the security lead can click straight to each.

## Recipe 5 — "Has project X been touched yet?"

Pre-wave readiness check — confirms a project is in the
pre-orchestrator baseline state.

```bash
curl -sH "PRIVATE-TOKEN: $GL_PAT" \
    -H "Content-Type: application/json" \
    -X POST "$HOST/api/graphql" \
    -d "{\"query\":\"{ project(fullPath: \\\"$PROJECT\\\") { vulnerabilities(first: 100) { nodes { stateTransitions { nodes { comment } } } } } }\"}" \
  | jq '[
        (.data.project.vulnerabilities.nodes // [])[].stateTransitions.nodes[]?.comment
        | select(. != null)
        | select(test("^Action: (FP-DISMISS|CONFIRM|RESOLVE)"))
      ] | length'
```

Returns 0 if the project has never been touched by the orchestrator.
Any positive integer = N orchestrator-driven transitions present.

## Recipe 6 — "Reconstruct a wave from `runs/` directories alone"

If the operator has the per-project run-reports archived (which the
requires for FCA SYSC 9.1.1R 5-year retention), the wave is fully
reconstructable from those JSON files without any GitLab API access.

Filter by mtime — find run-reports written within the last
`WAVE_MINUTES`:

```bash
WAVE_MINUTES=180   # tune to wave duration

find runs/ -name 'run-report.json' -mmin -"$WAVE_MINUTES" -print0 \
  | xargs -0 jq -s '
        map({
          run_id, project_path,
          version: .version.raw,
          vuln_count: (.vulns | length),
          outcomes: (
            .outcomes | group_by(.kind) | map({kind: .[0].kind, count: length})
          )
        })
      | {wave_projects: length, by_project: .}
      '
```

Returns a wave summary derived purely from operator-archived
artifacts. Cross-reference against Recipe 3 (GitLab-side counts) for
audit-trail integrity verification — the two should match.

## Recipe 7 — "Did the auto-dismiss attestation gate fire correctly?"

For attested-mode runs, the audit comment carries the `attestation=`
field. Confirm it matches the attestation YAML the operator declared.

```bash
curl -sH "PRIVATE-TOKEN: $GL_PAT" \
    -H "Content-Type: application/json" \
    -X POST "$HOST/api/graphql" \
    -d "{\"query\":\"{ project(fullPath: \\\"$PROJECT\\\") { vulnerabilities(first: 100) { nodes { stateTransitions { nodes { comment } } } } } }\"}" \
  | jq -r '[
        (.data.project.vulnerabilities.nodes // [])[].stateTransitions.nodes[]?.comment
        | select(. != null)
        | select(test("^Action: FP-DISMISS"))
        | capture("attestation=(?<att>[^\\n]+)").att
      ] | unique[]'
```

Returns the distinct `attestation=` URI values cited across all
FP-DISMISS actions in the project. Should match exactly one URI per
attested-mode wave; multiple URIs = the operator switched
attestation context mid-wave (worth investigating).

## Recipe 8 — "Confidence-distribution audit"

For EU AI Act Art. 14(4)(d) human-oversight evidence — what
confidence scores triggered autonomous dismissals?

```bash
for p in "${projects[@]}"; do
  curl -sH "PRIVATE-TOKEN: $GL_PAT" \
      -H "Content-Type: application/json" \
      -X POST "$HOST/api/graphql" \
      -d "{\"query\":\"{ project(fullPath: \\\"$p\\\") { vulnerabilities(first: 100) { nodes { stateTransitions { nodes { comment } } } } } }\"}"
done | jq -s -r '
    [
      .[]
      | (.data.project.vulnerabilities.nodes // [])[].stateTransitions.nodes[]?.comment
      | select(. != null)
      | select(test("^Action: FP-DISMISS"))
      | capture("confidence=(?<conf>[0-9.]+)").conf
      | tonumber
    ] as $scores
    | if ($scores | length) > 0 then
        {count: ($scores | length), min: ($scores | min), max: ($scores | max), mean: (($scores | add) / ($scores | length))}
      else
        {count: 0}
      end
'
```

Returns a confidence-score histogram across the wave's autonomous
dismissals. If `count: 0`, no autonomous dismissals happened (either
the wave ran in `mode=never` or no vuln passed the threshold).

**Calibration caveat.** The default `threshold: 0.9` (floor `0.7`)
is an engineering default, not a labelled-corpus-derived calibration
(see [`configuration.md`](./configuration.md) §"Threshold tuning").
A histogram saturating against the threshold is **not** evidence the
threshold is well-calibrated; it indicates LLM-output is clustered
near the cutoff and warrants either raising the threshold or
collecting customer-side labelled samples before increasing
autonomy.

## Cross-references

- [`statelessness-contract.md`](./statelessness-contract.md) — why
  the orchestrator doesn't keep an aggregate ledger locally
  operator runs each recipe in the wave lifecycle
  the 5-field audit comment shape (source-grounded)
- [`../examples/group-enum.py`](../examples/group-enum.py) — paginated
  group-recursive project enumeration reference
- [`configuration.md`](./configuration.md) §"Threshold tuning" —
  why threshold is an engineering default until labelled corpus exists
  Separation of Duties enforcement (audit comments record the
  attesting identity)
