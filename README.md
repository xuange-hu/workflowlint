# workflowlint

[![ci](https://github.com/xuange-hu/workflowlint/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/workflowlint/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-orange)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![rules](https://img.shields.io/badge/rules-12-lightgrey)](README.md#the-rules)

Audit GitHub Actions workflows for the twelve mistakes that leak secrets, cost
money, or quietly turn a red build green.

Every finding has a line number. There is no config file, no network call, and
the scan takes about a second.

> **Not on PyPI yet.** The commands below install the `v1` tag straight from
> git; the name on PyPI is reserved but nothing is published there. `pip
> install workflowlint` would 404 today.

```bash
pip install "workflowlint @ git+https://github.com/xuange-hu/workflowlint@v1"
workflowlint scan .
```

Nothing is installed yet (no PyPI release), so the honest command is:

```bash
git clone https://github.com/xuange-hu/workflowlint
cd workflowlint
pip install -e .
workflowlint scan /path/to/the/repo/you/care/about
```

Or call it as an action, which is how it runs on every pull request in the
repositories that use it:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
  - uses: xuange-hu/workflowlint@v1
    with:
      fail-on: error
      upload-sarif: "true"
```

Exit code is 0 when nothing at or above `--fail-on` (default `error`) was found,
1 when something was, 2 when the path could not be read. That makes it a
one-line CI gate:

```yaml
- run: pip install git+https://github.com/xuange-hu/workflowlint
- run: workflowlint scan . --fail-on error
```

## What it actually prints

Self-scan of this repository, which is the case where the tool has to be quiet:

```text
$ workflowlint scan .
workflowlint 0.1.0 · 1 file(s) · 0 finding(s) · clean
```

And the three deliberately broken workflows in `fixtures/bad`:

```text
$ workflowlint scan fixtures/bad
workflowlint 0.1.0 · 4 file(s) · 15 finding(s) · 4 error · 7 warning · 4 note

broken.yml
  E WF000  line 6  YAML error: mapping values are not allowed here

deploy.yml
  N WF005  line 1  no permissions: block — the token inherits the repository default
  N WF012  line 9 [deploy]  job 'deploy' has no timeout-minutes on a billed-at-a-premium runner
  E WF002  line 16 [deploy]  'actions/checkout@v4' checks out the head of the triggering run under workflow_run — untrusted code, privileged token
  W WF006  line 14 [deploy]  'actions/checkout@v4' is pinned to a mutable ref in a job with id-token: write
  W WF006  line 17 [deploy]  'aws-actions/configure-aws-credentials@v4' is pinned to a mutable ref in a job with id-token: write
  W WF006  line 20 [deploy]  'actions/upload-artifact@v4' is pinned to a mutable ref in a job with id-token: write
  W WF010  line 23 [deploy]  'actions/upload-artifact@v4' uploads '.' — that is .git and everything else in the workspace
  N WF009  line 25 [deploy]  'echo deploy' has continue-on-error — a failure here still reports success

pr-target.yml
  W WF004  line 6  permissions: write-all — every scope to every step
  E WF001  line 14 [triage]  'actions/checkout@v4' checks out the PR head under pull_request_target — fork code runs with the base repo's secrets
  N WF007  line 12 [triage]  'actions/checkout@v4' is pinned to a mutable ref
  E WF003  line 15 [triage]  'echo "PR ${{ github.event.pull_request.title }}"' interpolates ${{ github.event.pull_request.title }} into a shell script — pass it through env: and quote the variable

selfhosted.yml
  W WF011  line 11  id-token: write at workflow level — every job can mint an OIDC token
  W WF008  line 15 [e2e]  job 'e2e' targets a self-hosted runner

  rules: WF000×1, WF001×1, WF002×1, WF003×1, WF004×1, WF005×1, WF006×3, WF007×1, WF008×1, WF009×1, WF010×1, WF011×1, WF012×1
```

## `pin`: turn the warning into a diff

WF007 and WF006 tell you a tag can move. `pin` rewrites every mutable
`uses:` into the sha it points at today, keeps the tag as a comment, and
leaves anything it cannot resolve exactly as it was:

```console
$ workflowlint pin .github/workflows/ --write
.github/workflows/label.yml:12  pinned actions/checkout@v4 -> actions/checkout@11d5960a326750d5838078e36cf38b85af677262
workflowlint: pinned 1 ref(s)
```

```yaml
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
```

Rules it follows:

- `--check` exits 1 if anything is still mutable, for a CI gate that a human
  can fix with the same command plus `--write`.
- A line that already carries a sha, or a sha plus a comment, is left alone —
  the tool never rewrites a decision somebody already made.
- `./local-action` and `docker://` references are skipped.
- Resolution needs one request per distinct `owner/repo@ref`, cached; set
  `GITHUB_TOKEN` (or `GH_TOKEN`) because unauthenticated GitHub allows 60
  requests an hour per IP. A ref that 404s stays mutable and the command exits
  non-zero, so a stale action does not disappear silently.

## The rules

| id | level | what it catches |
| --- | --- | --- |
| WF000 | error | the file does not parse — the workflow silently never runs |
| WF001 | error | `pull_request_target` + checkout of `pull_request.head.*` — fork code, base secrets |
| WF002 | error | `workflow_run` + checkout of `workflow_run.head_sha` — the same trust hole, one hop later |
| WF003 | error | `${{ github.event.*.title }}` (or `.body`, `head_ref`, dispatch `inputs.*`) interpolated into `run:` |
| WF004 | warning | `permissions: write-all` |
| WF005 | note | no `permissions:` block — the token gets the repository default |
| WF006 | warning | mutable action ref in a job that holds `id-token: write` |
| WF007 | note | action referenced by a tag or branch instead of a sha |
| WF008 | warning | `runs-on: [self-hosted, …]` |
| WF009 | note | `continue-on-error` on a step or job |
| WF010 | warning | artifact path `.` — ships `.git` and whatever a previous step left behind |
| WF011 | warning | `id-token: write` at workflow level instead of on the deploy job |
| WF012 | note | no `timeout-minutes` on a macOS/Windows job (billed at 10x / 2x) |

`workflowlint rules` prints the same list from the code, `--json` included.

## Why not just pin everything and call it done

Pinning is rule WF007. The other eleven exist because the dangerous part is
usually the *combination*: a trigger that has secrets, a checkout that takes
the attacker's commit, and a `run:` that hands the attacker's string to a
shell. Each of those three is unremarkable alone. Together they are the
pattern behind most "action had access to our token" reports.

So WF001 is not "you use `pull_request_target`", it is "you use it *and* check
out the head". WF006 is not "you use a tag", it is "you use a tag *next to* an
OIDC token". The check is on the pair, which is why the false-positive rate
stays low enough to keep the linter switched on.

## Relation to other tools

`zizmor` is the reference implementation in this space and goes deeper on
expression taint analysis; `actionlint` is the type checker that catches
`if:` typos and bad runner labels. This tool is deliberately narrower: the
trigger × checkout × injection triangle, plus the cost and
silently-green switches. It runs in about a second, needs only PyYAML, and
emits SARIF for code scanning.

Within this account there is a second, larger workflow auditor — `civet`
(37 rules, zero dependencies, an `explain` mode). The split is deliberate:
`civet` is the one you install when you want the full rule set, and this one is
the engine `seclint` vendors because it is small, and the one that can also
**rewrite** the refs it complains about (`pin`). If both are installed, they
should agree on the injection findings; if they don't, that is a bug worth
filing against the smaller one.

## How it is built

`yaml.compose()` gives a node tree with `start_mark.line` on every node, so
findings point at the step that caused them instead of at line 1. No dict
round-trip, no separate line-index that drifts. The rules read nodes through
five helpers (`_get`, `_scalar`, `_seq`, `_mapping`, `_line`); adding a rule is
one function in `rules.py` and one branch in `engine.py`.

```text
src/workflowlint/
  rules.py    the twelve rules + the node helpers
  engine.py   walks triggers → permissions → jobs → steps
  model.py    Finding / Report / SARIF
  render.py   the two-lines-per-finding text format
  cli.py      scan / rules, --sarif, --fail-on
```

Tests: 36, including a negative case for every rule (`test_rules.py`), because a
linter that fires on the safe form gets uninstalled before it ever finds
anything.

## Same fleet

`workflowlint` is the tenth engine of [seclint](https://github.com/xuange-hu/seclint),
which dispatches by filename and merges SARIF, so one `seclint scan .` covers
Dockerfiles, compose files, `.env`, TLS certs, sshd, sudoers, cron and
workflows together.

## License

MIT.