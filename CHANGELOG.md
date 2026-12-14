# Changelog

## 0.1.0 — 2026-12-14

- Twelve rules over composed YAML nodes, so every finding carries a line
  number: pr_target/workflow_run checkouts of attacker-controlled refs,
  script injection through event payloads and dispatch inputs, write-all,
  missing permissions, mutable action refs (escalated to warning next to
  `id-token: write`), self-hosted runners, continue-on-error, whole-workspace
  artifacts, workflow-level OIDC, and no timeout on a runner billed at 2x/10x.
- `--sarif` for CI, `--fail-on` for gating, `scan` / `rules` subcommands.
- 36 tests, four fixture workflows, one of which is deliberately unparsable.
