"""Generate the orchestrator's remediation issue and record its run metadata."""
from __future__ import annotations

from itertools import chain
from urllib.parse import quote, urlsplit

from ..domain.sanitize import (
    redact_pii_patterns,
    sanitize_for_markdown_body,
    sanitize_for_single_field,
    sanitize_title,
)
from ..domain.vulnerability import Vulnerability


def _field(value: str | None, max_len: int = 200) -> str:
    return sanitize_for_single_field(value, max_len=max_len)


def _body_text(value: str | None, max_len: int) -> str:
    return sanitize_for_markdown_body(redact_pii_patterns(value), max_len=max_len)


def _link(label: str, url: str | None) -> str:
    if not url or any(char.isspace() or ord(char) < 32 for char in url):
        return label
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in ("https", "http") or not parsed.hostname or parsed.username:
            return label
    except ValueError:
        return label
    escaped = quote(url, safe=":/?&=#%+@!~,;*-._")
    return f"[{label}]({escaped})"


def render_issue_title(vuln: Vulnerability) -> str:
    return sanitize_title(f"SAST remediation: {redact_pii_patterns(vuln.title)}")


def render_issue_body(
    vuln: Vulnerability,
    *,
    fp_reasoning: str,
    run_id: str,
    orchestrator_version: str,
    confidence_score: float | None = None,
    decision_iso_utc: str = "",
    attested_by: str = "",
) -> str:
    """Render the scanner summary, references and evidence for human follow-up."""
    finding_id = _field(vuln.gid.rsplit("/", 1)[-1], max_len=80)
    summary = [
        "## Finding",
        f"- Source finding: {_link(finding_id, vuln.web_url)}",
        f"- Severity: {_field(vuln.severity, max_len=50)}",
    ]
    if vuln.location_file and vuln.location_file != "__unspecified__":
        location = _field(vuln.location_file, max_len=300)
        if vuln.location_start_line:
            location += ":" + _field(str(vuln.location_start_line), max_len=24)
        summary.append(f"- Location: {location}")
    scanner = " / ".join(
        _field(value) for value in (vuln.scanner_name, vuln.scanner_vendor, vuln.scanner_version)
        if value
    )
    if scanner:
        summary.append(f"- Scanner: {scanner}")

    record = [
        "## Triage record",
        f"- orchestrator: {_field(orchestrator_version, max_len=32)}",
        f"- run_id: {_field(run_id, max_len=64)}",
    ]
    if decision_iso_utc:
        record.append(f"- decision_at_utc: {_field(decision_iso_utc, max_len=40)}")
    if attested_by:
        record.append(f"- recorded_by: {_field(attested_by, max_len=80)}")
    if confidence_score is not None:
        record.append(f"- DAP confidence score: {confidence_score:.3f}")

    sections = ["\n".join(summary), "\n".join(record)]
    for heading, value, limit in (
        ("Scanner evidence", vuln.description, 4000),
        ("Suggested remediation", vuln.solution, 2000),
        ("Duo reasoning", fp_reasoning, 4000),
    ):
        if cleaned := _body_text(value, max_len=limit):
            sections.append(f"## {heading}\n\n{cleaned}")

    references = []
    identifiers = ((item.name or item.external_id, item.url) for item in vuln.identifiers)
    links = ((item.name or item.url, item.url) for item in vuln.links)
    for label, url in chain(identifiers, links):
        if cleaned := _field(label):
            references.append(f"- {_link(cleaned, url)}")
    if references:
        sections.append("## References\n" + "\n".join(references))
    sections.append("For the full record, see the linked finding and run-report.json.")
    return "\n\n".join(sections)
