# Configuration reference

> **Audience.** Operator setting up the orchestrator for a project or CI pipeline. Walks the `.config.example.yml` schema section by section + annotates each knob.

The orchestrator resolves configuration in layered precedence: CLI flags > env vars > YAML file > built-in defaults. CLI / env are documented in `--help`; YAML is the canonical surface for nightly CI pipelines.

## YAML schema overview

The committed example template is [`.config.example.yml`](../.config.example.yml). Copy to `config.yml` (gitignored) at the repo root, OR pass an explicit path via `--config /path/to/config.yml`. Search-path resolution order:

1. Explicit `--config <path>` (highest precedence)
2. `GITLAB_DAP_ORCHESTRATOR_CONFIG` env var → path
3. `./config.yml` (current working directory)
4. `~/.config/gitlab-dap-vuln-orchestrator/config.yml`

First match wins. The PAT token NEVER lives in the YAML — only in the `GL_PAT` environment variable. The config loader fail-fasts (exit 5) on any token-shaped value or any key matching `token` / `pat` / `gl_pat` / `private_token`.

Top-level sections:

```yaml
gitlab:       # tenant + project pointers
selection:    # what vulns enter the pipeline
triage:       # DAP-flow trigger + poll knobs
partition:    # routing decisions + auto-dismiss attestation
resolve:      # post-triage state-mutation behavior (currently minimal)
validate:     # post-mutation re-query behavior
reporting:    # run-report output
operational:  # HTTP retry + logging + concurrency
```

A minimum-viable config (just enough to run): [`../examples/minimum-config.yml`](../examples/minimum-config.yml).

An attestation-enabled config (automatic false-positive dismissal): [`../examples/attested-config.yml`](../examples/attested-config.yml).

## `gitlab` section

```yaml
gitlab:
  host: https://gitlab.example.com    # env: GITLAB_HOST; CLI: --gitlab-host
  project: your-group/your-project     # env: PROJECT; CLI: --project
```

- **`host`** — full GitLab instance URL with `https://`. The orchestrator refuses plain `http://` (TLS-required check at client init).
- **`project`** — full project path (group/subgroup/project, URL-encoded if needed). The orchestrator resolves to the numeric project ID via REST `GET /api/v4/projects/:encoded_path` at first SELECT call.

The `GL_PAT` PAT MUST be supplied via the env var, never YAML. See [`getting-started.md`](./getting-started.md) under “Inspect a project you control”.

## `selection` section

```yaml
selection:
  severity: [critical, high]    # env: SEVERITY; CLI: --severity
  report_types: [sast]           # env: REPORT_TYPES; CLI: --report-types
  max_vulns: 100                 # env: MAX_VULNS; CLI: --max-vulns
```

- **`severity`** — list of severity levels to include. GraphQL enum values; case-insensitive (lowercase OK in YAML). Allowed: `critical`, `high`, `medium`, `low`, `info`. Defaults match the regulated-customer "critical + high backlog" focus.
- **`report_types`** — list of scanner types. Currently only `sast` is fully wired (this is a SAST FP detection orchestrator). `dependency_scanning`, `container_scanning`, `secret_detection` SELECT-side filtering works but the TRIAGE / PARTITION / RESOLVE stages don't apply.
- **`max_vulns`** — hard cap on how many vulns enter the pipeline per run. Defaults to 100. Each vuln consumes ~1 DAP credit on the trigger call. Set carefully against your GitLab Credits budget.

## `triage` section

```yaml
triage:
  flow_definition: sast_fp_detection/v1
  poll_timeout_seconds: 300                      # how long to wait for latestFlag
  max_concurrent_flows: 3                         # env: DAP_CONCURRENCY
  # ai_catalog_item_consumer_id: 12345           # env: AI_CATALOG_ITEM_CONSUMER_ID;
                                                   # CLI: --ai-catalog-item-consumer-id
```

- **`flow_definition`** — the foundational flow to trigger. Hardcoded to `sast_fp_detection/v1` for v0.2. `secrets_fp_detection/v1` planned for v0.3.
- **`poll_timeout_seconds`** — total time to poll `Vulnerability.latestFlag` for each triggered workflow. Default 300s (5 min). The DAP analysis typically takes 3–4 min on a typical SAST vuln; bump to 600 for slow tenants or complex code.
- **`max_concurrent_flows`** — `ThreadPoolExecutor` worker count for parallel DAP triggers. Each worker is one in-flight workflow; total credits = workers × in-flight time. Defaults to 3.
- **`agent_privileges_set`** — named set of `agent_privileges` integers. `standard` = `[1,2,3,4,5]` (read_write_files / read_only_gitlab / read_write_gitlab / run_commands / use_git). `minimal` = `[1,2]`.

## `partition` section — the autonomy gate

These settings control automatic false-positive dismissal. Live runs can still confirm findings and create issues when dismissal is disabled.

```yaml
partition:
  auto_dismiss: never                # legacy v0.1.x knob; MUST stay "never"
  confidence_markers:                # v0.1 regex-fallback markers (deprecated;
                                      # the structured-flag classifier is preferred)
    - "false positive with high confidence"
    - "no exploitable path"
    - "input is sanitized"

  # The v0.2 autonomy gate. Default mode=never → all FP-classified vulns route to
  # HUMAN_DEFERRED for manual review. Enabling mode=attested requires the fields below
  # and a comparison against the execution identity at startup.
  #
  # auto_dismiss_fp:
  #   mode: attested
  #   attestation_ref: "https://example.com/sox-controls/2026-Q2-vuln-fp-auto-dismiss"
  #   attested_by: "compliance-officer-jane"     # username / role-id; NOT email
  #   attested_at: "2026-05-15T10:00:00Z"        # ISO 8601 UTC
  #   threshold: 0.9                              # min 0.7; lower values must be
                                                   # justified in attestation_ref
```

### `auto_dismiss` (legacy)

The v0.1.x knob. MUST remain `never` in v0.2 — any other value is rejected at config-load with exit 5. The v0.2 autonomy decision happens in `auto_dismiss_fp` below.

### `confidence_markers` (deprecated regex fallback)

Substrings in the LLM rationale text that classify the vuln as FP under the v0.1 regex parser. v0.2 prefers `Vulnerability.latestFlag.status` (`DETECTED_AS_FP` / `DETECTED_AS_NOT_FP`) — the structured-flag classifier (M2). These markers fire only when `latestFlag.status` is empty (DAP poll timed out before the flag populated).

### `auto_dismiss_fp` — the attestation block

Attested mode can enable automatic false-positive dismissal. The operator supplies the approval reference and identity. The tool checks the configured fields and compares the execution and approval identity strings. Validate the approval and your organization's controls separately.

#### `mode`

- **`never`** (default) — autonomous FP-dismissal disabled. Every FP routes to human review.
- **`attested`** — autonomous FP-dismissal enabled. The config loader checks field presence, the reference format, and the threshold floor.

#### `attestation_ref`

URI pointing to the change-management record that documents the operator's decision to enable autonomous FP-dismissal. Must match one of:

- `http://` / `https://` — Confluence page, internal docs, etc.
- `jira:` — Jira ticket
- `gitlab:` — GitLab issue / epic
- `file:` — operator-local file (audit trail still on disk)

Free-text values are rejected at config-load. Length capped at 200 chars (the value embeds verbatim in every audit comment).

#### `attested_by`

The human responsible for the attestation. Must be a **username or role identifier**, NOT an email address (GDPR Art. 5(c) data-minimization — emails are rejected at config-load).

At startup, the orchestrator checks the execution identity: this value MUST NOT equal the PAT-bound user's `username`, `name`, or `email` (NFKC-normalized + casefold-compared, to defeat homoglyph / width-form bypass). Same-identity → exit 6 with a structured `sod_violation` log + redacted stderr message.

In practice: the operator running the orchestrator (the PAT identity) is the *execution* identity; `attested_by` is the *authorizing* identity. For a regulated customer, these must be different humans.

#### `attested_at`

Supply the UTC timestamp of the approval in ISO 8601 format. The config loader checks that this field is populated. Keep the timestamp in the referenced approval record for audit.

#### `threshold`

Floor on the DAP `latestFlag.confidenceScore` required for an autonomous FP-dismiss to fire. **Default 0.9**. Hard floor 0.7 — config-load rejects any lower value. Higher thresholds (0.95+) reduce auto-action volume.

The default 0.9 is an **engineering default**, not calibration-derived. v0.3 will publish a documented calibration on a labelled corpus; until then, operators who lower below 0.85 should document the basis in `attestation_ref`.

##### Threshold tuning

The threshold can be tuned per wave by editing the YAML. Two failure
modes to watch for:

1. **Threshold too low** — autonomous dismissals on weakly-supported
   classifications. Customer security lead's spot-check reviews
   should catch these; if concurrence-with-LLM falls below 90%,
   raise the threshold by 0.05 + re-attest.
2. **Threshold saturating** — every DISMISSED outcome is at the
   threshold floor (e.g. histogram shows all confidence values
   between 0.90 and 0.93 with `threshold: 0.9`). This indicates the
   LLM is clustering its outputs near the cutoff and is **not**
   evidence the threshold is well-calibrated. Run
   [`audit-ledger.md`](./audit-ledger.md) Recipe 8 after each wave;
   a saturating histogram warrants raising the threshold or
   collecting customer-side labelled samples before scaling.

### What activates when `mode=attested`

1. **Config-load validation**: approval fields required; `attestation_ref` URI shape enforced; `attested_by` not-email enforced; `threshold ≥ 0.7` enforced.
2. **Separation-of-Duties check**: `/api/v4/user` queried at orchestrator startup; PAT identity vs `attested_by` compared.
3. **FCA SYSC 9.1.1R / EU AI Act stderr warning**: emitted at startup naming the regulatory frameworks (FCA / EU AI Act Art. 12(4) / NIS2 Art. 21(3)) the operator must confirm their records-retention policy satisfies.
4. **Structured log event**: `LOG.warning("attested_mode_activated", ...)` for SIEM ingestion.
5. **Runtime behavior**: any DAP-classified FP with `confidenceScore >= threshold` lands a `vulnerabilityDismiss(dismissalReason: FALSE_POSITIVE)` mutation + the canonical 5-field audit comment + a 6th `confidence=` field.

### Reviewing dismissal policy

1. **Run 1–N**: `mode=never`. Manually review the FP candidates the orchestrator surfaces in `HUMAN_DEFERRED` outcomes. Verify the LLM rationale matches your security team's understanding.
2. **Decide**: confirm with the compliance / change-control board that autonomous-FP-dismissal is acceptable under your SOX §404 / FCA SYSC controls.
3. **Run N+1...**: flip to `mode=attested` with the appropriate attestation_ref + a `compliance-officer-<name>` identity for `attested_by` + a `threshold` calibrated against the manually-reviewed FP rate.

## `resolve` section

```yaml
resolve:
  issue_grouping: file              # currently the only supported value
  default_reviewers: []             # not yet wired in v0.2
```

The M4 cut produces **one issue per vulnerability**, not file-grouped. `issue_grouping` is a forward-compatible field stub; only `file` is accepted (any other value rejected at config-load). `default_reviewers` is a forward-compatible YAML stub for v0.3 reviewer-auto-assignment.

## `validate` section

```yaml
validate:
  enabled: true
  pipeline_timeout_minutes: 30
  expect_vmp_auto_resolve: true
```

- **`enabled`** — toggle the Stage 5 VALIDATE re-query. When true, the orchestrator re-queries `Vulnerability.state` for every ISSUE_LINKED outcome to confirm post-mutation observability.
- **`pipeline_timeout_minutes`** — placeholder for v0.3 CI-pipeline-wait orchestration; not wired in v0.2.
- **`expect_vmp_auto_resolve`** — placeholder for v0.3 VMP `auto_resolve` policy integration; not wired in v0.2.

## `reporting` section

```yaml
reporting:
  output_dir: runs
  formats: [json, markdown]
  report_to_issue: null    # IID to post Markdown summary as note; not wired in v0.2
```

- **`output_dir`** — directory where run-reports land. Defaults to `runs/`. The orchestrator creates `<output_dir>/<run_id>/` with `chmod 0700` and writes `run-report.json` + `run-report.md`.
- **`formats`** — which report formats to emit. Defaults to both. Drop `json` if you only need operator-readable Markdown (NOT recommended — the JSON is the compliance-tier evidence).
- **`report_to_issue`** — placeholder for v0.3 GitLab-issue-comment posting; not wired in v0.2.


## `operational` section

```yaml
operational:
  http_timeout_seconds: 30
  max_failures: 5         # not wired in v0.2 — MUST remain at default 5
  retry_attempts: 3
  log_level: INFO         # env: LOG_LEVEL
```

- **`http_timeout_seconds`** — per-request HTTP timeout against GitLab API.
- **`max_failures`** — placeholder for v0.3 abort-on-N-failures gate. Currently must remain at default `5` (config-load rejects any other value to prevent silent operator surprise).
- **`retry_attempts`** — number of retry attempts on transient failures (429, 5xx). The `api/retry.py` wrapper applies exponential backoff with `Retry-After`-header awareness.
- **`log_level`** — `DEBUG` / `INFO` / `WARNING` / `ERROR`. Defaults to `INFO`. Use `DEBUG` (or `--verbose`) for first-run troubleshooting.

## Putting it together — minimum config

The simplest valid YAML, suitable for a first dry-run:

```yaml
# examples/minimum-config.yml
gitlab:
  host: https://gitlab.example.com
  project: your-group/your-project
selection:
  severity: [high]
  max_vulns: 5
```

The orchestrator fills in every other knob from defaults. Run with:

```bash
GL_PAT='glpat-...' python -m gitlab_dap_vuln_orchestrator --config config.yml --dry-run run
```

## Putting it together — attested config

Once you're past dry-run + manual-review iteration and ready to enable autonomous FP-dismissal, the minimum attested config:

```yaml
# examples/attested-config.yml
gitlab:
  host: https://gitlab.example.com
  project: your-group/your-project
selection:
  severity: [critical, high]
  max_vulns: 100
partition:
  auto_dismiss_fp:
    mode: attested
    attestation_ref: "https://your-confluence/sox-controls/2026-Q2-orchestrator-attestation"
    attested_by: "compliance-officer-jane"
    attested_at: "2026-05-15T10:00:00Z"
    threshold: 0.9
```

Reminder: `attested_by` MUST be different from the PAT-bound user's identity. If your CI runner's PAT is bound to `gitlab-bot-fp-orchestrator`, then `attested_by` cannot be `gitlab-bot-fp-orchestrator`.

## Related

- Command-line flags: `python -m gitlab_dap_vuln_orchestrator run --help`
