# Statelessness contract

> **Audience.** Customer compliance officer, security architect, or
> external auditor reviewing whether the orchestrator's "what has
> happened" trail is reconstructible solely from authoritative state
> in GitLab.

The orchestrator is **stateless on the operator's workstation**. Every
decision it makes derives from two sources of truth, both inside
GitLab:

1. **The vulnerability report**: `Project.vulnerabilities` GraphQL —
   carries `state`, `latestFlag` (the AI classification +
   confidence), `resolvedOnDefaultBranch`, `issueLinks`,
   `mergeRequests`, `stateTransitions`.
2. **The operator's YAML config**: severity / phase / max-vulns /
   attestation block. Operator-supplied input, not state.

The orchestrator does **not** read prior `runs/<run_id>/` directories
to make decisions. The local `runs/` directory is a write-only
audit-evidence sink, not a cache.

## What this means in practice

### Idempotency

Re-running the orchestrator against the same project with the same
config is safe. Already-mutated vulns are filtered out by the SELECT
phase — they no longer match `state: DETECTED` (for `--phase fp-only`)
or `state: CONFIRMED + hasIssues: false` (for `--phase remediate`).
The orchestrator picks up where the prior run left off without
re-acting on anything.

### Multi-machine portability

The orchestrator can be moved to a different workstation
mid-trial without losing context. The new operator clones the repo,
exports `GL_PAT`, points the orchestrator at the same project — and
gets exactly the same SELECT result the prior operator would have.

### Survives operator-side data loss

If the operator's workstation crashes mid-wave + the local `runs/`
directory is lost, the **per-vuln audit comments** posted to each
mutated vulnerability remain. The wave can be reconstructed from
GitLab state alone via the recipes in
[`audit-ledger.md`](./audit-ledger.md). The lost `runs/<run_id>/`
files carry the verbatim LLM rationale (length-capped + PII-redacted
copy is in the audit comment; the unredacted version is only in
`runs/`) — that's the cost of workstation-side data loss, and it
motivates the operator-archive responsibility documented in

### No "resume from checkpoint" — and you don't need one

There is no `--resume <run_id>` flag. If a run fails partway through
(network drop, PAT revoked, runner killed), re-running the same
command picks up cleanly: the SELECT phase filters out anything
already mutated, and the rest of the wave proceeds.

The orchestrator's `--max-vulns` cap is per-run, not per-state. A
re-run with the same `--max-vulns 100` against a project that's been
partially processed will pull the **next** 100 still-DETECTED vulns,
not the same 100 that were already actioned.

## Verification recipes (for the auditor)

Each recipe is something an external auditor can run against the
orchestrator's installation to confirm the statelessness claim. None
require source-code access.

### Recipe 1 — No on-disk state besides `runs/`

Positive-match for state-file extensions outside `runs/`. If any of these
appear, the orchestrator is caching state on disk (file a bug).

```bash
# Look for cache / state / checkpoint files anywhere in the working dir
# (except .venv, .git, and runs/). Expected: no output.
find /path/to/orchestrator/workdir -type f \
    -not -path '*/.git/*' \
    -not -path '*/.venv/*' \
    -not -path '*/runs/*' \
    -not -path '*/.pytest_cache/*' \
    -not -path '*/.ruff_cache/*' \
    -not -path '*/.mypy_cache/*' \
    -not -path '*/__pycache__/*' \
    \( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \
       -o -name '*.cache' -o -name '*.state' -o -name '*.checkpoint' \
       -o -name '*.pickle' -o -name '*.pkl' -o -name '*.shelf' \
       -o -name '*.leveldb' -o -name '*.rdb' \)
```

Expected: empty. The orchestrator does not persist state files between
runs — every decision derives from GitLab GraphQL state.

### Recipe 2 — Re-run picks up correctly (idempotency via SSOT)

This recipe tests **idempotency via the SELECT filter** — a consequence
of statelessness, not statelessness itself. A stateful orchestrator
could appear idempotent if its local cache happened to match GitLab
state. Recipe 2 demonstrates that even when local state is destroyed
(simulated workstation data loss), the next run correctly skips
already-actioned vulns because GitLab is the SSOT.

```bash
# Run 1: process 5 vulns
python -m gitlab_dap_vuln_orchestrator run \
    --project your-group/your-project \
    --severity high --max-vulns 5 --phase fp-only

# Note the run-id + outcome counts. Say 3 CONFIRMED + 1 DISMISSED + 1 HUMAN_DEFERRED.

# Delete the local run-report (simulate workstation data loss).
rm -rf runs/<run_id>/

# Run 2: same command, same project.
python -m gitlab_dap_vuln_orchestrator run \
    --project your-group/your-project \
    --severity high --max-vulns 5 --phase fp-only
```

Expected on Run 2: the 3 CONFIRMED + 1 DISMISSED vulns from Run 1 are
no longer selected (they're not DETECTED anymore). The new run picks
up either the next batch of DETECTED vulns or zero if the project is
clean.

### Recipe 3 — Identical YAML + identical project state = identical decisions

```bash
# Snapshot project state via GraphQL.
curl -sH "PRIVATE-TOKEN: $GL_PAT" \
    -H "Content-Type: application/json" \
    -X POST https://your.gitlab.example.com/api/graphql \
    -d '{"query":"{ project(fullPath: \"your-group/your-project\") { vulnerabilities(first:100) { nodes { id state severity reportType latestFlag { status confidenceScore } } } } }"}' \
    > snapshot1.json

# Operator A runs --dry-run on workstation A
GL_PAT=... python -m gitlab_dap_vuln_orchestrator run \
    --project your-group/your-project \
    --severity high --max-vulns 5 --phase fp-only --dry-run

# Move to workstation B. Operator B runs the same command.
GL_PAT=... python -m gitlab_dap_vuln_orchestrator run \
    --project your-group/your-project \
    --severity high --max-vulns 5 --phase fp-only --dry-run
```

Expected: identical outcomes in both run-reports. Same `selected`
count, same per-vuln classifications + decisions. If the two
workstations' run-reports diverge, either the GraphQL state changed
between the runs (someone else mutated a vuln; legitimate divergence)
or the orchestrator is not stateless (file a bug).

### Recipe 4 — Audit trail readable from GitLab alone

```bash
# Pick one of the vulns mutated by a recent orchestrator run.
# Query its state-transitions via GraphQL.
curl -sH "PRIVATE-TOKEN: $GL_PAT" \
    -H "Content-Type: application/json" \
    -X POST https://your.gitlab.example.com/api/graphql \
    -d '{"query":"{ vulnerability(id: \"gid://gitlab/Vulnerability/<id>\") { state stateTransitions { nodes { fromState toState comment dismissalReason } } } }"}'
```

Expected: a `comment` field on each transition carrying the
canonical 5-field shape (`Action:`, `run_id=`, `orchestrator=`,
`attestation=`, `rationale=`, plus `confidence=` for FP-DISMISS).
This is the SOX §404 ICFR evidence trail; it does not depend on the
operator's `runs/` directory.

See [`audit-ledger.md`](./audit-ledger.md) for cross-project
reconstruction recipes.

## What is stateful: LLM rationale prose

The orchestrator's **classification + confidence-score outputs** are
stable across re-runs against an unchanged vulnerability — the
`Vulnerability.latestFlag` connection caches the DAP result, so a
re-trigger returns the cached classification (typically within 5s for
already-flagged vulns).

The orchestrator's **rationale prose** is **not** deterministic. Each
DAP `sast_fp_detection/v1` invocation generates fresh LLM-authored
rationale text. Re-running a wave a day later produces:

- The **same** PartitionAction per vuln (FP-DISMISS / CONFIRM /
  HUMAN_DEFERRED) — driven by classification + confidence, both
  cached.
- The **same** numeric confidence score for already-flagged vulns
  (cached on `latestFlag`).
- **Different** rationale prose per vuln (LLM regenerates the text).

An auditor running Recipe 3 between two waves a week apart will see
the same outcomes + the same numeric attestation evidence, with
different rationale text in the 5-field audit comments. This is
**expected and disclosed**, not a statelessness violation.

A planned `latestFlag`-staleness-skip mode (see
let operators skip the DAP re-trigger entirely when a fresh flag is
present, preserving rationale prose across re-runs at the cost of
ignoring any LLM-output drift between releases.

## What is NOT stateless

For completeness, three things the orchestrator does that aren't
state-free in the strictest sense — none of them break the contract:

1. **DAP triggers consume credits.** Each `sast_fp_detection/v1`
   workflow invocation costs ~1 DAP credit, attributed to the PAT
   user's namespace. This is a side effect of the underlying GitLab
   billing model, not orchestrator state.
2. **GitLab `audit_events`** records the orchestrator's REST/GraphQL
   calls under the PAT user. These are tenant-owned audit records,
   not orchestrator state — but they ARE additional evidence the
   auditor can correlate against the per-vuln comments.
3. **The local `runs/` directory** carries verbatim LLM rationales
   (compliance-tier evidence). This is operator-owned state, not
   orchestrator-cached state. The orchestrator never reads from it.

## Cross-references

- [`audit-ledger.md`](./audit-ledger.md) — how to reconstruct
  "what has happened" from GitLab alone
  retention for the `runs/` directory
  — Separation of Duties enforcement (also stateless: re-verified
  at every run)
- [`../README.md`](../README.md) for the CLI overview and six-stage
  pipeline framing
