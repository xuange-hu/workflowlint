# Changelog

## 0.2.0 — 2026-12-14

- **`workflowlint pin`**: rewrite mutable `uses:` refs into commit shas, keep
  the tag as a trailing comment, `--write` / `--check`, one cached API request
  per distinct `owner/repo@ref`. Lines that already carry a sha (with or
  without a comment) are never touched, and a ref that cannot be resolved is
  reported and left as-is instead of being silently dropped.
- 44 tests: `tests/test_pin.py` drives the rewriter with an injected resolver,
  so it asserts indentation, comment preservation, dedupe and the 404 path
  without a network call.

## 0.1.0 — 2026-12-14

- Twelve rules over composed YAML nodes, so every finding carries a line
  number: pr_target/workflow_run checkouts of attacker-controlled refs,
  script injection through event payloads and dispatch inputs, write-all,
  missing permissions, mutable action refs (escalated to warning next to
  `id-token: write`), self-hosted runners, continue-on-error, whole-workspace
  artifacts, workflow-level OIDC, and no timeout on a runner billed at 2x/10x.
- `--sarif` for CI, `--fail-on` for gating, `scan` / `rules` subcommands.
- 36 tests, four fixture workflows, one of which is deliberately unparsable.
