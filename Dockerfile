FROM python:3.11-slim AS base

WORKDIR /app

# Errata E7: README.md must be present before `pip install .` because
# pyproject.toml references it via `readme = "README.md"`.
COPY pyproject.toml README.md LICENSE ./
COPY gitlab_dap_vuln_orchestrator/ ./gitlab_dap_vuln_orchestrator/

RUN pip install --no-cache-dir .

ENTRYPOINT ["python", "-m", "gitlab_dap_vuln_orchestrator"]
CMD ["--help"]
