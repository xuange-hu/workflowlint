"""Command line.

Exit codes: 0 clean at the chosen threshold, 1 something at or above it,
2 the path could not be read. Same contract as the rest of the fleet, so a
seclint dispatch can read it without a special case.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .__about__ import __version__
from .engine import scan_path
from .model import SEVERITIES, Report, dump_sarif
from .render import render_text
from .rules import REGISTRY


def _fail(report: Report, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITIES.index(fail_on)
    return any(SEVERITIES.index(f.severity) >= threshold for f in report.findings)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="workflowlint",
        description="Audit GitHub Actions workflows for the mistakes that leak secrets.",
    )
    p.add_argument("--version", action="version", version=f"workflowlint {__version__}")
    sub = p.add_subparsers(dest="cmd")

    scan = sub.add_parser("scan", help="scan a repository or a single workflow file")
    scan.add_argument("path", nargs="?", default=".", help="repo root or .yml file")
    scan.add_argument("--sarif", nargs="?", const="-", default=None, help="write SARIF (default stdout with -)")
    scan.add_argument("--json", action="store_true", help="print the JSON report instead of text")
    scan.add_argument(
        "--fail-on",
        default="error",
        choices=[*SEVERITIES, "none"],
        help="exit 1 when a finding at or above this level exists (default: error)",
    )

    pin = sub.add_parser("pin", help="rewrite mutable action refs into commit shas")
    pin.add_argument("paths", nargs="+", help="workflow files, or directories to search")
    pin.add_argument("--write", action="store_true", help="edit the files in place")
    pin.add_argument("--check", action="store_true", help="exit 1 when anything is still mutable")
    pin.add_argument("--no-comment", action="store_true", help="do not keep the tag as a comment")

    rules = sub.add_parser("rules", help="list the rules")
    rules.add_argument("--json", action="store_true")
    return p


def cmd_rules(as_json: bool) -> int:
    if as_json:
        print(
            json.dumps(
                [
                    {
                        "id": r.id,
                        "name": r.name,
                        "severity": r.severity,
                        "title": r.title,
                    }
                    for r in REGISTRY.values()
                ],
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    for r in REGISTRY.values():
        print(f"{r.id}  {r.severity:<7}  {r.title}")
    return 0


def _workflow_files(paths: list[str]) -> list[str]:
    out: list[str] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            out.append(str(p))
            continue
        found = sorted(p.glob(".github/workflows/*.y*ml")) or sorted(p.rglob("*.y*ml"))
        out.extend(str(f) for f in found)
    return out


def cmd_pin(args) -> int:
    files = _workflow_files(args.paths)
    if not files:
        print("workflowlint: no workflow files found", file=sys.stderr)
        return 2

    total, problems = 0, []
    for path in files:
        import workflowlint.pin as pin_module

        resolver = pin_module.resolve
        new_text, rewrites, issues = pin_module.pin_text(
            Path(path).read_text(encoding="utf-8"),
            path,
            resolver,
            write_comment=not args.no_comment,
        )
        problems.extend(issues)
        total += len(rewrites)
        if rewrites and args.write:
            Path(path).write_text(new_text, encoding="utf-8")
        for rewrite in rewrites:
            where = f"{path}:{rewrite.line}"
            verb = "pinned" if args.write else "would pin"
            print(f"{where}  {verb} {rewrite.before} -> {rewrite.after}")

    for problem in problems:
        print(f"workflowlint: {problem}", file=sys.stderr)

    if total == 0 and not problems:
        print(f"workflowlint: {len(files)} file(s), everything already pinned")
    elif not args.write:
        print(f"workflowlint: {total} ref(s) mutable — rerun with --write to pin them")
    else:
        print(f"workflowlint: pinned {total} ref(s)")

    if args.check and total:
        return 1
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd is None:
        build_parser().print_help()
        return 0
    if args.cmd == "pin":
        return cmd_pin(args)
    if args.cmd == "rules":
        return cmd_rules(args.json)

    path = Path(args.path)
    if not path.exists():
        print(f"workflowlint: {path}: no such file or directory", file=sys.stderr)
        return 2

    files, findings = scan_path(path)
    report = Report(version=__version__, files=[str(f) for f in files], findings=findings)

    if args.sarif is not None:
        text = dump_sarif(report, REGISTRY, None if args.sarif == "-" else args.sarif)
        if args.sarif == "-":
            print(text)
    elif args.json:
        print(json.dumps(report.to_json(), indent=2, ensure_ascii=False))
    else:
        print(render_text(report))

    return 1 if _fail(report, args.fail_on) else 0