# Glossary

Domain terms used across the orchestrator's docs + audit comments + run-reports.

### Attestation YAML
Operator-supplied reference, approval identity, and timestamp for the automatic false-positive dismissal mode. The CLI checks the required configuration and compares the configured approval identity against the token identity at startup.

### Audit comment (5-field)
The structured GitLab comment posted on every state-mutated vulnerability. Five mandatory lines: `Action` / `run_id` / `orchestrator` / `attestation` / `rationale`. FP-DISMISS adds a 6th `confidence=` line carrying the DAP confidence score. The comment records the action and rationale; the `run_id` cross-references `runs/<run_id>/run-report.json` for the verbatim LLM rationale.

### DAP (Duo Agent Platform)
GitLab's runtime for AI agents + foundational flows. Exposed via `/api/v4/ai/duo_workflows/workflows`. The orchestrator drives DAP from the outside via this REST surface.

### Dry-run
Orchestrator mode (`--dry-run` flag) that skips every state-mutating call (DAP trigger, vulnerability mutations, REST issue create, vuln-issue link) while still running the read-only stages. The Markdown run-report carries a `[DRY RUN]` watermark. Use this for every first-run on a new project + every change to the YAML config.

### Foundational flow
A GitLab Duo AI workflow scoped to a specific developer-experience task. Two flows the orchestrator currently uses or coordinates with:
- `sast_fp_detection/v1` — analyzes a SAST vulnerability + emits a structured `latestFlag` with classification + confidence + rationale
- `developer/v1` — produces a fix MR for a linked issue (not driven by the orchestrator in v0.2; manual curl probe verified reachable)

### Gate 1 (bot-token rejection)
GitLab's `check_duo_credits_access` policy rejects all `bot: true` PATs at the workflow-create endpoint. Project Access Tokens, Group Service Accounts, and Composite-Identity SAs cannot drive DAP. Enforcement: every supported GitLab version (18.8 onward). Mitigation: use a real-user PAT.

### Gate 3 (service-account required, 18.11+)
GitLab 18.11.0 added a service-account requirement to the `start_workflow` Grape route (commit `e2839f681d13`). On 18.11+, a PAT-authed human caller without composite-identity binding gets a 403 `"Service account is required but was not provided"`. Mitigation: pass `ai_catalog_item_consumer_id` in the POST body (M8).

### `latestFlag`
The `Vulnerability.latestFlag` GraphQL connection. After `sast_fp_detection/v1` runs against a vulnerability, the flag is written with `origin: "ai_sast_fp_detection"`, `status: "DETECTED_AS_FP"` or `"DETECTED_AS_NOT_FP"`, `confidenceScore: <0.0-1.0>`, `description: <LLM rationale>`. The orchestrator polls this until the flag populates or `poll_timeout_seconds` elapses.

### M0–M9 (milestones)
Internal milestone identifiers used in the orchestrator's CHANGELOG + audit comments. Customer-relevant ones:
- M3 = state-transition mutations + attestation + SoD
- M4 = remediation issue creation + vuln↔issue link
- M5 = auto-fire detection (in progress)
- M6 = `vulnerabilityResolve` sweep + multi-phase fan-out (in progress)
- M7 = `--dry-run` mode
- M8 = 18.11+ auth via `--ai-catalog-item-consumer-id`
- M9 = convergence reporting (in progress)


### Phase
The orchestrator's `--phase` filter scopes which vulns enter the pipeline. Three phases:
- `fp-only` — fresh DETECTED vulns (no linked issue, no MR); the FP-triage entry point
- `remediate` — already-CONFIRMED vulns without linked issues; (v0.2) the orchestrator emits M4 issues for these
- `resolve` — CONFIRMED + `resolvedOnDefaultBranch: true`; the auto-resolve sweep
- `all` — currently collapses to `fp-only` with a WARN; M6 will fan out across all three

### Reporter+
GitLab role short-hand. Reporter is the lowest role with read access to vulnerabilities. State-mutation mutations (`vulnerabilityConfirm`/`Dismiss`/`Resolve`) empirically require Maintainer+ or instance admin (not Developer, despite source-grounded research suggesting otherwise). The audit comment + linked issue are visible to Reporter+.

### `resolvedOnDefaultBranch`
A `Vulnerability` field that flips `false → true` after a fix MR merges + the next SAST scanner pipeline runs successfully + does NOT re-detect the vulnerability. The orchestrator's `--phase resolve` filter matches `CONFIRMED + resolvedOnDefaultBranch: true` and calls `vulnerabilityResolve` to advance to terminal RESOLVED state.

### Run-report
Output of one orchestrator run. Two-tier:
- `runs/<run_id>/run-report.json` — compliance-owned; verbatim LLM rationale, no redaction
- `runs/<run_id>/run-report.md` — operator-readable; length-capped + PII-redacted + Markdown-sanitized; carries `[DRY RUN]` watermark when applicable


### Run ID
A unique identifier for each orchestrator invocation, format `YYYYMMDDTHHMMSSZ-<8 hex chars>`. The `run_id` cross-references the run-report files + every audit comment posted by that run. Collision-resistant for parallel-CI execution (32-bit suffix).

### Separation of Duties (SoD)
SOX §404 + SOC 2 CC6.3 control principle requiring the human who AUTHORIZED a state-changing action to be different from the human who EXECUTED it. The orchestrator enforces this in code: when `auto_dismiss_fp.mode=attested`, the YAML `attested_by` value MUST NOT equal the PAT user's `username`, `name`, or `email` (NFKC-normalized comparison). Same-identity = exit 6.

### State machine (per-vuln)
The v0.2 vulnerability lifecycle:
```
DETECTED → CONFIRMED → RESOLVED
       └→ DISMISSED (terminal; FP)
```
Each transition is one GraphQL mutation + one 5-field audit comment. The orchestrator partitions each vuln into one of four PartitionActions: `DISMISS_VIA_FP_FLAG`, `CONFIRM_AND_REMEDIATE`, `RESOLVE_DETECTED_GONE`, `HUMAN_REVIEW`.

### SSOT (Single Source of Truth)
The GitLab vulnerability report — `Project.vulnerabilities` GraphQL — is the SSOT for vulnerability state. The orchestrator is idempotent across runs because every selection re-reads SSOT; already-mutated vulns are filtered out by the phase filter. Operators rolling back v0.2 → v0.1.3 safely rely on SSOT: v0.1.3 reads v0.2-written states as authoritative.

### `vulnerabilityConfirm` / `vulnerabilityDismiss` / `vulnerabilityResolve`
The three per-vuln state-transition GraphQL mutations. Each takes a single Vulnerability GID + a `comment` string (where the orchestrator places the 5-field audit comment). Each requires `:admin_vulnerability` permission (empirically Maintainer+ / admin). All three live in `gitlab_dap_vuln_orchestrator/api/mutations.py`.
