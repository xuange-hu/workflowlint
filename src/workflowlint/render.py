"""Text and JSON rendering.

The text format is two lines per finding at most, because a CI log is read
while a build is red and nobody scrolls.
"""

from __future__ import annotations

from .model import SEVERITIES, Report

_ICON = {"error": "E", "warning": "W", "note": "N"}


def render_text(report: Report) -> str:
    lines: list[str] = []
    counts = report.counts()
    head = " · ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES) if counts[s])
    lines.append(
        f"workflowlint {report.version} · {len(report.files)} file(s) · "
        f"{len(report.findings)} finding(s) · {head or 'clean'}"
    )

    current = None
    for f in report.findings:
        if f.path != current:
            current = f.path
            lines.append("")
            lines.append(f.path)
        job = f" [{f.job}]" if f.job else ""
        lines.append(f"  {_ICON[f.severity]} {f.rule}  line {f.line}{job}  {f.message}")

    if report.findings:
        lines.append("")
        per_rule = report.by_rule()
        lines.append("  rules: " + ", ".join(f"{k}×{v}" for k, v in per_rule.items()))
    return "\n".join(lines)