"""`pin` rewrites tags into shas without touching anything it cannot resolve."""

from __future__ import annotations

import pytest

from workflowlint.pin import PinError, pin_text

TAG = "a" * 40
OTHER = "b" * 40


def fake(repo: str, ref: str) -> str:
    if repo == "broken/action":
        raise PinError(f"{repo}@{ref}: HTTP 404")
    return TAG if ref.startswith("v") else OTHER


def test_rewrites_a_tag_and_keeps_it_as_a_comment():
    text = "    steps:\n      - uses: actions/checkout@v4\n"
    new, rewrites, problems = pin_text(text, "w.yml", fake)
    assert problems == []
    assert f"- uses: actions/checkout@{TAG} # v4" in new
    assert rewrites[0].line == 2
    assert rewrites[0].before == "actions/checkout@v4"


def test_preserves_indentation_and_trailing_lines():
    text = "jobs:\n  a:\n    steps:\n        - uses: actions/setup-node@v4\n          with:\n            node-version: 20\n"
    new, _, _ = pin_text(text, "w.yml", fake)
    assert "        - uses: actions/setup-node@%s # v4" % TAG in new
    assert "            node-version: 20" in new


def test_already_pinned_is_untouched():
    text = f"      - uses: actions/checkout@{TAG}\n"
    new, rewrites, problems = pin_text(text, "w.yml", fake)
    assert new == text and rewrites == [] and problems == []


def test_existing_comment_is_trusted_and_skipped():
    text = "      - uses: actions/checkout@v4 # someone already decided\n"
    new, rewrites, _ = pin_text(text, "w.yml", fake)
    assert new == text and rewrites == []


def test_unresolvable_ref_is_left_alone_and_reported():
    text = "      - uses: broken/action@v1\n      - uses: actions/checkout@v4\n"
    new, rewrites, problems = pin_text(text, "w.yml", fake)
    assert "broken/action@v1" in new
    assert len(rewrites) == 1
    assert problems and "404" in problems[0]


def test_same_ref_resolved_once():
    calls = []

    def counting(repo: str, ref: str) -> str:
        calls.append((repo, ref))
        return TAG

    text = "".join(f"      - uses: actions/checkout@v4\n" for _ in range(5))
    new, rewrites, _ = pin_text(text, "w.yml", counting)
    assert len(rewrites) == 5
    assert calls == [("actions/checkout", "v4")]


def test_no_comment_mode():
    text = "      - uses: actions/checkout@v4\n"
    new, _, _ = pin_text(text, "w.yml", fake, write_comment=False)
    assert f"actions/checkout@{TAG}\n" in new and "# v4" not in new


def test_local_and_docker_refs_are_not_repo_refs():
    text = "      - uses: ./local\n      - uses: docker://alpine:3.20\n"
    new, rewrites, _ = pin_text(text, "w.yml", fake)
    assert new == text and rewrites == []
