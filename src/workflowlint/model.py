"""Findings, severities and the tiny SARIF projection.

Nothing here imports PyYAML: the model is what the CLI prints and what seclint
merges, so it stays free of anything that could fail to import at runtime.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("note", "warning", "error")

_LEVEL = {"error": "error", "warning": "warning", "note": "note"}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    message: str
    path: str
    line: int
    job: str = ""

    @property
    def sort_key(self) -> tuple[str, int, str]:
        return (self.path, self.line, self.rule)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "line": self.line,
            "job": self.job,
        }


@dataclass
class Report:
    version: str
    files: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def by_rule(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.rule] = out.get(f.rule, 0) + 1
        return dict(sorted(out.items()))

    def to_json(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "files": self.files,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.findings],
        }


def to_sarif(report: Report, rules: dict[str, Any]) -> dict[str, Any]:
    """SARIF 2.1.0 with the rule metadata filled in.

    GitHub rejects an upload whose ``rules`` array repeats a rule id, so the
    rule list is built from the registry in registry order and results only
    reference it by id.
    """
    used = {f.rule for f in report.findings}
    sarif_rules = []
    for rule_id, meta in rules.items():
        if rule_id not in used:
            continue
        sarif_rules.append(
            {
                "id": rule_id,
                "name": meta.name,
                "shortDescription": {"text": meta.title},
                "fullDescription": {"text": meta.help},
                "defaultConfiguration": {"level": _LEVEL[meta.severity]},
                "helpUri": meta.url,
            }
        )

    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule,
                "level": _LEVEL[f.severity],
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {"job": f.job} if f.job else {},
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "workflowlint",
                        "version": report.version,
                        "informationUri": "https://github.com/xuange-hu/workflowlint",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def dump_sarif(report: Report, rules: dict[str, Any], path: str | None) -> str:
    text = json.dumps(to_sarif(report, rules), indent=2, ensure_ascii=False)
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return text