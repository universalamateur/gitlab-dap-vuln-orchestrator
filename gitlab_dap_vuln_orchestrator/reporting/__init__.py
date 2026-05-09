"""Stage 6 RunRecord renderers.

json_report.render_json(record) — verbatim, compliance-owned (SPEC §3.6).
markdown_report.render_markdown(record) — sanitized + length-capped excerpts only.
"""

from .json_report import render_json
from .markdown_report import render_markdown

__all__ = ["render_json", "render_markdown"]
