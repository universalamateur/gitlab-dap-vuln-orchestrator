# Getting started

## Try a synthetic project

From the checkout, install the project and its test dependencies using the [README](../README.md#quickstart). Then run:

    python -m pytest -q -k quickstart

The test runs the real CLI with a mocked GitLab API and a synthetic SAST finding. It checks that dry run selects the finding and defers it for human review. It also verifies that the only API operations were simulated reads. The matching [Markdown](../examples/sample-run-report.md) and [JSON](../examples/sample-run-report.json) reports show the output.

## Inspect a project you control

Use a disposable GitLab project with SAST findings and confirm your instance supports the GitLab Duo workflow before any live use. The example configuration uses placeholders. Copy it to the ignored local filename and edit the GitLab host and project:

    cp examples/minimum-config.yml config.yml

Supply your access token to the process through the `GL_PAT` environment variable. Keep tokens out of YAML and Git. Run the global options before the `run` subcommand:

    python -m gitlab_dap_vuln_orchestrator --config config.yml --dry-run run

An authenticated dry run contacts the configured instance to read its version, token identity, and findings. It neither starts a Duo workflow nor creates issues or changes vulnerability state. Since it skips Duo classification, the report shows the selected findings and their deferral for human review.

The reports go under `runs/<run_id>/` by default. Keep them private when they contain project details, user information, or model reasoning.

## Run against the test project

Removing the dry-run flag starts a live run. Live operation may consume GitLab Duo credits, confirm findings, and open and link confidential issues. The default false-positive dismissal mode defers findings classified as false positives. Review the [configuration settings](configuration.md) before enabling any automated dismissal.

## Build a container locally

    docker build -t dap-vuln-orchestrator:local .
    docker run --rm dap-vuln-orchestrator:local

The default container command prints CLI help. Building the image requires a base image and the Python dependencies. The container uses the same CLI as the Python installation.
