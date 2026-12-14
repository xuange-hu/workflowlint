"""Pin `uses:` to commit shas.

The linter tells you the tag can move. This rewrites the tag into the sha it
points at *today*, keeps the tag as a trailing comment so a human can still read
the workflow, and is idempotent: a line that already carries a 40-hex ref is
left alone.

Network access is one request per distinct ``owner/repo@ref``, cached across
files. A token is honoured from ``GITHUB_TOKEN``/``GH_TOKEN`` because
unauthenticated GitHub gives 60 requests an hour per IP — enough for one small
repository, not for a matrix of twenty actions.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass

SHA40 = re.compile(r"^[0-9a-f]{40}$")

# `      - uses: actions/checkout@v4            # comment`
LINE = re.compile(
    r"^(?P<lead>\s*(?:-\s+)?uses:\s*)(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"
    r"@(?P<ref>[^\s#]+)(?P<rest>[^\n]*)$",
    re.M,
)


class PinError(RuntimeError):
    """Resolution failed; the line is left untouched and reported."""


def _token() -> str | None:
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None


def resolve(repo: str, ref: str, token: str | None = None, timeout: float = 15.0) -> str:
    """The commit sha that ``repo@ref`` points at right now."""
    url = f"https://api.github.com/repos/{repo}/commits/{ref}"
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    token = token or _token()
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.load(response)
    except urllib.error.HTTPError as exc:  # 404 = tag moved away, 403 = rate limit
        detail = "rate limited" if exc.code == 403 else f"HTTP {exc.code}"
        raise PinError(f"{repo}@{ref}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise PinError(f"{repo}@{ref}: {exc}") from exc
    sha = payload.get("sha", "")
    if not SHA40.match(sha):
        raise PinError(f"{repo}@{ref}: response carried no commit sha")
    return sha


@dataclass
class Rewrite:
    path: str
    before: str
    after: str
    line: int


def pin_text(
    text: str,
    path: str = "workflow.yml",
    resolver=resolve,
    write_comment: bool = True,
) -> tuple[str, list[Rewrite], list[str]]:
    """Return ``(new_text, rewrites, problems)``.

    ``resolver(repo, ref)`` is injected so the tests do not touch the network.
    """
    rewrites: list[Rewrite] = []
    problems: list[str] = []
    cache: dict[tuple[str, str], str] = {}

    def replace(match: re.Match[str]) -> str:
        repo, ref, rest = match.group("repo"), match.group("ref"), match.group("rest")
        if SHA40.match(ref):
            return match.group(0)
        if rest.strip().startswith("#"):
            return match.group(0)  # already annotated: trust the owner's intent
        key = (repo, ref)
        if key not in cache:
            try:
                cache[key] = resolver(repo, ref)
            except PinError as exc:
                problems.append(str(exc))
                return match.group(0)
        sha = cache[key]
        comment = f" # {ref}" if write_comment else ""
        line = f"{match.group('lead')}{repo}@{sha}{comment}"
        rewrites.append(
            Rewrite(
                path=path,
                before=f"{repo}@{ref}",
                after=f"{repo}@{sha}",
                line=text[: match.start()].count("\n") + 1,
            )
        )
        return line

    return LINE.sub(replace, text), rewrites, problems


def pin_file(path: str, resolver=resolve, write: bool = False) -> tuple[str, list[Rewrite], list[str]]:
    with open(path, encoding="utf-8") as fh:
        original = fh.read()
    new_text, rewrites, problems = pin_text(original, path, resolver)
    if write and rewrites:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(new_text)
    return new_text, rewrites, problems