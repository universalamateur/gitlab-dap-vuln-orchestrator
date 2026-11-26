# GitLab DAP Vulnerability Orchestrator

A Python tool for triaging GitLab SAST findings with GitLab Duo and recording the decisions. This personal adaptation is based on the [GitLab upstream project](https://gitlab.com/gitlab-com/cs-tools/gitlab-cs-tools/gitlab-dap-vuln-orchestrator). It packages a historical implementation as version 0.2.0a8. API compatibility with current GitLab versions has not been verified. Install from the current tree. Earlier revisions are retained as development history.

## Quickstart

Use Python 3.11 or later. Installing dependencies may contact the configured Python package index.

    python -m venv .venv
    . .venv/bin/activate
    python -m pip install -e '.[dev]'
    python -m gitlab_dap_vuln_orchestrator --help
    python -m pytest -q -k quickstart

The quickstart test runs the CLI against a synthetic project through a mocked transport. It requires no GitLab account and makes no network requests. See the generated [Markdown](examples/sample-run-report.md) and [JSON](examples/sample-run-report.json) reports.

Run the full mocked suite with:

    python -m pytest tests/unit tests/integration

An authenticated dry run reads findings from a GitLab instance and leaves its state unchanged. A live run can start Duo workflows, consume credits, and change vulnerability records even with automatic false-positive dismissal disabled. See the [operator guide](docs/getting-started.md), [configuration reference](docs/configuration.md), and [audit ledger](docs/audit-ledger.md).

Reports can contain project data, Duo reasoning, and operator metadata. Store them under your organization's access and retention policies.

Distributed under the [MIT license](LICENSE). GitLab and GitLab Duo are names of the upstream products referenced by this tool.
