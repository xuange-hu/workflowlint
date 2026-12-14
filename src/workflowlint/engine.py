"""Walk one workflow and emit findings."""

from __future__ import annotations

import re
from pathlib import Path

from .model import Finding
from .rules import (
    _EXPR,
    _SHA,
    _UNTRUSTED,
    _UNTRUSTED_TRIGGERS,
    _get,
    _jobs,
    _line,
    _mapping,
    _scalar,
    _seq,
    _steps,
    _triggers,
)

_UNPINNED_OK = ("./", "docker://")


def _uses_ref(value: str) -> str:
    if "@" not in value:
        return ""
    return value.rsplit("@", 1)[1].strip()


def _is_unpinned(value: str) -> bool:
    """A mutable ref (tag, branch, ``@main``) can be re-pointed by its owner.

    Local actions (``./``) and container images are out of scope: one is in the
    repository already, the other is not an action.
    """
    if not value or value.startswith(_UNPINNED_OK):
        return False
    ref = _uses_ref(value)
    if not ref:
        return False
    return not _SHA.match(ref)


def _permissions(node) -> dict[str, str]:
    """``permissions:`` is either a scalar (read-all) or a mapping."""
    from yaml.nodes import ScalarNode

    if isinstance(node, ScalarNode):
        return {"__all__": node.value}
    return {k: _scalar(v) for k, v in _mapping(node)}


def _checkout_ref(step) -> str:
    with_node = _get(step, "with")
    return _scalar(_get(with_node, "ref"))


def _first_line(script: str) -> str:
    for line in script.splitlines():
        if line.strip():
            return line.strip()[:60]
    return "step"


def _scan_repo_root_artifact(value: str) -> bool:
    v = value.strip().strip("'\"")
    return v in (".", "./", ".\\", "${{ github.workspace }}", "${{github.workspace}}")


def scan_text(text: str, path: str, version: str = "0.0.0") -> list[Finding]:
    import yaml
    from yaml.nodes import MappingNode  # noqa: F401  (documented type)

    try:
        root = yaml.compose(text)
    except yaml.YAMLError as exc:
        line = getattr(getattr(exc, "problem_mark", None), "line", 0) or 0
        return [
            Finding(
                rule="WF000",
                severity="error",
                message=f"YAML error: {str(exc).splitlines()[0]}",
                path=path,
                line=line + 1,
            )
        ]
    if root is None:
        return [
            Finding(
                rule="WF000",
                severity="error",
                message="Empty workflow file",
                path=path,
                line=1,
            )
        ]

    out: list[Finding] = []
    triggers = _triggers(root)
    trigger_line = _line(_get(root, "on"))

    # --- workflow-level permissions -----------------------------------------
    perms_node = _get(root, "permissions")
    if perms_node is None:
        out.append(
            Finding(
                rule="WF005",
                severity="note",
                message="no permissions: block — the token inherits the repository default",
                path=path,
                line=_line(root),
            )
        )
    else:
        perms = _permissions(perms_node)
        if perms.get("__all__") == "write-all":
            out.append(
                Finding(
                    rule="WF004",
                    severity="warning",
                    message="permissions: write-all — every scope to every step",
                    path=path,
                    line=_line(perms_node),
                )
            )
        if perms.get("id-token") == "write":
            out.append(
                Finding(
                    rule="WF011",
                    severity="warning",
                    message="id-token: write at workflow level — every job can mint an OIDC token",
                    path=path,
                    line=_line(_get(perms_node, "id-token") or perms_node),
                )
            )

    if triggers & _UNTRUSTED_TRIGGERS and "pull_request" not in triggers:
        pass  # per-rule checks below decide; kept for readability

    for job_name, job_line, job in _jobs(root):
        job_perms = _permissions(_get(job, "permissions")) if _get(job, "permissions") else {}
        oidc = job_perms.get("id-token") == "write"

        runs_on_node = _get(job, "runs-on")
        runs_on = _scalar(runs_on_node) or " ".join(_scalar(n) for n in _seq(runs_on_node))
        if "self-hosted" in runs_on:
            out.append(
                Finding(
                    rule="WF008",
                    severity="warning",
                    message=f"job '{job_name}' targets a self-hosted runner",
                    path=path,
                    line=_line(runs_on_node),
                    job=job_name,
                )
            )
        if _get(job, "timeout-minutes") is None and re.search(r"macos|windows", runs_on):
            out.append(
                Finding(
                    rule="WF012",
                    severity="note",
                    message=f"job '{job_name}' has no timeout-minutes on a billed-at-a-premium runner",
                    path=path,
                    line=_line(job),
                    job=job_name,
                )
            )

        for _idx, step in _steps(job):
            uses = _scalar(_get(step, "uses"))
            run_node = _get(step, "run")
            name = _scalar(_get(step, "name")) or uses or _first_line(_scalar(run_node))

            # WF001 / WF002: privileged trigger + PR-head checkout
            if uses.startswith("actions/checkout"):
                ref = _checkout_ref(step)
                if "pull_request_target" in triggers and (
                    "pull_request.head" in ref or "head_ref" in ref
                ):
                    out.append(
                        Finding(
                            rule="WF001",
                            severity="error",
                            message=(
                                f"'{name}' checks out the PR head under pull_request_target"
                                " — fork code runs with the base repo's secrets"
                            ),
                            path=path,
                            line=_line(_get(step, "with") or step),
                            job=job_name,
                        )
                    )
                if "workflow_run" in triggers and (
                    "workflow_run.head_sha" in ref or "workflow_run.head_branch" in ref
                ):
                    out.append(
                        Finding(
                            rule="WF002",
                            severity="error",
                            message=(
                                f"'{name}' checks out the head of the triggering run"
                                " under workflow_run — untrusted code, privileged token"
                            ),
                            path=path,
                            line=_line(_get(step, "with") or step),
                            job=job_name,
                        )
                    )

            # WF003: untrusted context inside run:
            if run_node is not None:
                body = _scalar(run_node)
                for match in _EXPR.finditer(body):
                    expr = match.group(1)
                    if _UNTRUSTED.search(expr):
                        out.append(
                            Finding(
                                rule="WF003",
                                severity="error",
                                message=(
                                    f"'{name}' interpolates ${{{{ {expr.strip()} }}}} into a shell script"
                                    " — pass it through env: and quote the variable"
                                ),
                                path=path,
                                line=_line(run_node),
                                job=job_name,
                            )
                        )
                        break

            # WF006 / WF007: mutable action refs
            if _is_unpinned(uses):
                if oidc:
                    out.append(
                        Finding(
                            rule="WF006",
                            severity="warning",
                            message=(
                                f"'{uses}' is pinned to a mutable ref in a job with id-token: write"
                            ),
                            path=path,
                            line=_line(step),
                            job=job_name,
                        )
                    )
                else:
                    out.append(
                        Finding(
                            rule="WF007",
                            severity="note",
                            message=f"'{uses}' is pinned to a mutable ref",
                            path=path,
                            line=_line(step),
                            job=job_name,
                        )
                    )

            # WF009: continue-on-error
            coe = _get(step, "continue-on-error")
            if coe is not None and _scalar(coe) != "false":
                out.append(
                    Finding(
                        rule="WF009",
                        severity="note",
                        message=f"'{name}' has continue-on-error — a failure here still reports success",
                        path=path,
                        line=_line(coe),
                        job=job_name,
                    )
                )

            # WF010: artifact of the whole workspace
            if "upload-artifact" in uses:
                artifacts = _get(step, "with")
                path_value = _scalar(_get(artifacts, "path"))
                if _scan_repo_root_artifact(path_value):
                    out.append(
                        Finding(
                            rule="WF010",
                            severity="warning",
                            message=(
                                f"'{name}' uploads '{path_value}' — that is .git and everything else in the workspace"
                            ),
                            path=path,
                            line=_line(_get(artifacts, "path") or step),
                            job=job_name,
                        )
                    )

        # job-level continue-on-error
        job_coe = _get(job, "continue-on-error")
        if job_coe is not None and _scalar(job_coe) != "false":
            out.append(
                Finding(
                    rule="WF009",
                    severity="note",
                    message=f"job '{job_name}' has continue-on-error — a red job reports success",
                    path=path,
                    line=_line(job_coe),
                    job=job_name,
                )
            )

    _ = trigger_line  # reserved: findings currently point at the offending step
    return out


def scan_file(path: Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return scan_text(text, path.as_posix())


def scan_path(path: Path, display: str | None = None) -> tuple[list[Path], list[Finding]]:
    """A file is scanned as-is; a directory is scanned for workflows."""
    if path.is_file():
        shown = display or path.name
        return [path], [f for f in _relabel(scan_file(path), shown)]

    files: list[Path] = []
    workflows = path / ".github" / "workflows"
    if workflows.is_dir():
        files = sorted(p for p in workflows.iterdir() if p.suffix in (".yml", ".yaml"))
    else:
        # monorepo layout, or a directory that simply holds workflow files
        files = sorted(
            p for p in path.rglob("*.y*ml") if p.parent.name == "workflows"
        ) or sorted(path.rglob("*.y*ml"))
    findings: list[Finding] = []
    for p in files:
        try:
            rel = p.relative_to(path).as_posix()
        except ValueError:  # pragma: no cover
            rel = p.name
        if display:
            rel = f"{display.rstrip('/')}/{rel}"
        findings.extend(_relabel(scan_file(p), rel))
    return files, findings


def _relabel(findings: list[Finding], path: str) -> list[Finding]:
    return [
        Finding(f.rule, f.severity, f.message, path, f.line, f.job) for f in findings
    ]