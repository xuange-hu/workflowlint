"""The twelve rules.

Every rule reads a *composed* YAML node tree rather than a dict, because a node
carries ``start_mark.line``. A workflow finding without a line number is a
rumour; with one it is a diff.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .model import Finding

try:  # pragma: no cover - import guard is exercised by the CLI smoke test
    from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode
except ModuleNotFoundError:  # pragma: no cover
    raise SystemExit(
        "workflowlint needs PyYAML: python -m pip install PyYAML"
    ) from None


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    title: str
    help: str
    severity: str
    url: str = "https://github.com/xuange-hu/workflowlint#rules"


REGISTRY: dict[str, Rule] = {}


def rule(rule_id: str, name: str, title: str, help_text: str, severity: str) -> None:
    REGISTRY[rule_id] = Rule(rule_id, name, title, help_text, severity)


rule(
    "WF000",
    "unparsable-workflow",
    "The file is not valid YAML",
    "A workflow that does not parse never runs, and the failure shows up as "
    "a silent 'no checks' rather than a red build. Fix the syntax first.",
    "error",
)
rule(
    "WF001",
    "pull-request-target-checkout",
    "pull_request_target checking out the PR head",
    "pull_request_target runs with the base repository's token and secrets. "
    "Checking out the head of the pull request puts fork code on that runner, "
    "so the fork author chooses what executes with those secrets. Split the "
    "workflow: unprivileged job builds and uploads an artifact, a "
    "workflow_run job downloads and labels.",
    "error",
)
rule(
    "WF002",
    "workflow-run-checkout",
    "workflow_run checking out the triggering run's head",
    "workflow_run inherits secrets and a write token. Checking out the head "
    "sha of the run that triggered it re-introduces the same trust problem as "
    "pull_request_target: the earlier workflow may have run fork code.",
    "error",
)
rule(
    "WF003",
    "script-injection",
    "Untrusted event data interpolated into run:",
    "${{ }} is substituted before the shell sees the script, so a PR title "
    "containing $(curl ...) becomes shell. Pass the value through env: and "
    "quote the variable in the script instead.",
    "error",
)
rule(
    "WF004",
    "write-all-permissions",
    "permissions: write-all",
    "write-all hands every scope to every step, including third-party actions "
    "and anything they execute. Grant the one scope the job actually needs.",
    "warning",
)
rule(
    "WF005",
    "no-permissions-block",
    "No top-level permissions: block",
    "Without a permissions block the token gets the repository default, which "
    "on older repositories is read/write. Set contents: read and add scopes "
    "per job.",
    "note",
)
rule(
    "WF006",
    "unpinned-action-with-oidc",
    "Mutable action ref in a job that can mint OIDC tokens",
    "A job with id-token: write can exchange a token for cloud credentials. "
    "An action referenced by a tag or branch can be re-pointed by its owner, "
    "so pin the commit sha.",
    "warning",
)
rule(
    "WF007",
    "unpinned-action",
    "Action referenced by a mutable ref",
    "Tags and branches move. Pinning the commit sha (with the version in a "
    "trailing comment) makes the workflow reproducible and keeps a hijacked "
    "tag from shipping into your build.",
    "note",
)
rule(
    "WF008",
    "self-hosted-runner",
    "Job runs on a self-hosted runner",
    "A self-hosted runner is not reset between jobs, and on a public "
    "repository fork pull requests can reach it. Treat the workspace, the "
    "credentials and the machine itself as attacker-writable.",
    "warning",
)
rule(
    "WF009",
    "continue-on-error",
    "A failing step is allowed to report success",
    "continue-on-error: true turns a red step green. On a gate that is the "
    "difference between 'CI passes' and 'CI passed after everything failed'.",
    "note",
)
rule(
    "WF010",
    "workspace-artifact",
    "Artifact path covers the whole workspace",
    "Uploading the repository root ships .git, any file a previous step "
    "created, and whatever a checkout left in the credential store.",
    "warning",
)
rule(
    "WF011",
    "workflow-level-oidc",
    "id-token: write granted at workflow level",
    "At workflow level every job inherits the ability to mint an OIDC token, "
    "including jobs that only lint. Grant it on the one job that deploys.",
    "warning",
)
rule(
    "WF012",
    "no-timeout-on-expensive-runner",
    "No timeout-minutes on a macOS/Windows job",
    "GitHub bills macOS at 10x and Windows at 2x the Linux rate, and the "
    "default job timeout is six hours. A hung step is an expensive way to "
    "learn that.",
    "note",
)


# --- node helpers -----------------------------------------------------------

def _get(node: Node | None, key: str) -> Node | None:
    if not isinstance(node, MappingNode):
        return None
    for k, v in node.value:
        if isinstance(k, ScalarNode) and k.value == key:
            return v
    return None


def _scalar(node: Node | None, default: str = "") -> str:
    if isinstance(node, ScalarNode):
        return node.value
    return default


def _seq(node: Node | None) -> list[Node]:
    return list(node.value) if isinstance(node, SequenceNode) else []


def _mapping(node: Node | None) -> list[tuple[str, Node]]:
    if not isinstance(node, MappingNode):
        return []
    return [(k.value, v) for k, v in node.value if isinstance(k, ScalarNode)]


def _line(node: Node | None, fallback: int = 1) -> int:
    if node is None:
        return fallback
    return node.start_mark.line + 1


def _jobs(root: Node) -> list[tuple[str, int, Node]]:
    jobs = _get(root, "jobs")
    out: list[tuple[str, int, Node]] = []
    for name, node in _mapping(jobs):
        out.append((name, _line(node), node))
    return out


def _steps(job: Node) -> list[tuple[int, Node]]:
    return [(i, s) for i, s in enumerate(_seq(_get(job, "steps")))]


def _triggers(root: Node) -> set[str]:
    node = _get(root, "on")
    if isinstance(node, ScalarNode):
        return {node.value}
    if isinstance(node, SequenceNode):
        return {_scalar(n) for n in node.value}
    return {k for k, _ in _mapping(node)}


def _trigger_node(root: Node) -> Node | None:
    return _get(root, "on")


_SHA = re.compile(r"^[0-9a-f]{40}$")
_EXPR = re.compile(r"\$\{\{(.+?)\}\}", re.S)

# Fields an attacker controls in the event payload: titles, bodies, branch
# names, commit messages, file names, labels. Anything here can carry shell.
_UNTRUSTED = re.compile(
    r"(?:"
    r"github\.(?:"
    r"event\.(?:issue|pull_request|discussion|comment|review|review_comment"
    r"|head_commit|commits|workflow_run|release|pages)\.(?:title|body|head\.ref"
    r"|head\.label|head\.sha|ref|name|message|label\.name|head_branch)"
    r"|head_ref"
    r"|event\.inputs\.[A-Za-z0-9_-]+"
    r")"
    r"|(?<![\w.])inputs\.[A-Za-z0-9_-]+"
    r")"
)

_UNTRUSTED_TRIGGERS = {
    "pull_request_target",
    "issue_comment",
    "discussion_comment",
    "workflow_run",
    "issues",
    "pull_request_review",
    "pull_request_review_comment",
}