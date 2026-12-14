# Contributing

Two useful contributions, in order of value:

## A rule that is missing

A rule belongs here only if it can name **what an attacker gains**. "This looks
risky" is not a rule. The shape that has worked: a trigger, a checkout, and an
injection that only matters together — `pull_request_target` alone is fine,
`pull_request_target` + `actions/checkout` of `head.sha` + a `run:` that
interpolates the payload is an incident.

Add it in `src/workflowlint/rules.py` with `@rule(...)`, return a `Finding` with
the line number from the node (`start_mark.line + 1`), add a fixture under
`fixtures/bad/` plus one under `fixtures/good/` that must stay silent, then run:

```bash
PYTHONPATH=src python -m pytest -q
python -m workflowlint scan fixtures/bad --fail-on none
python -m workflowlint scan fixtures/good --fail-on none   # must print 0 findings
```

The clean fixture is not optional: a rule that fires on a correct workflow makes
every other finding in the report cheaper.

## A false positive

Open the issue template, or send a PR with the fixture. False positives are
treated as bugs, not opinions — a gate people disable is worse than no gate.

## Style

- Standard library plus PyYAML, nothing else. This is vendored into `seclint` and
  has to stay a copy, not a dependency tree.
- Every finding carries a line number and the text that triggered it.
- Tests are pytest, and `fixtures/good` must be scanned by the test suite so a
  new rule cannot quietly start matching correct YAML.
