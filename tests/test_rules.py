"""One test per rule, plus the false positives that matter.

Every negative case here is a pattern that *looks* like the bug but is not,
because a linter that cries on the safe form gets switched off in a week.
"""

from __future__ import annotations

from workflowlint.engine import scan_text

HEAD = """name: t
on: {triggers}
"""


def rules_of(yaml_text: str) -> list[str]:
    return [f.rule for f in scan_text(yaml_text, "t.yml")]


def test_unparsable_file_is_reported_with_a_line():
    findings = scan_text("on: push\njobs:\n  a:\n   runs-on: x\n    steps: []\n", "t.yml")
    assert [f.rule for f in findings] == ["WF000"]
    assert findings[0].line >= 1


def test_empty_file():
    assert rules_of("") == ["WF000"]


def test_pull_request_target_checkout_of_head():
    findings = scan_text(
        HEAD.format(triggers="pull_request_target")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
""",
        "t.yml",
    )
    assert "WF001" in [f.rule for f in findings]
    wf001 = [f for f in findings if f.rule == "WF001"][0]
    assert wf001.severity == "error"
    assert wf001.job == "a"


def test_pull_request_target_without_head_checkout_is_fine():
    rules = rules_of(
        HEAD.format(triggers="pull_request_target")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: echo base
"""
    )
    assert "WF001" not in rules


def test_workflow_run_checkout_of_triggering_run():
    rules = rules_of(
        HEAD.format(triggers="workflow_run")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
"""
    )
    assert "WF002" in rules


def test_script_injection_through_pr_title():
    findings = scan_text(
        HEAD.format(triggers="pull_request")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
""",
        "t.yml",
    )
    hit = [f for f in findings if f.rule == "WF003"]
    assert hit and hit[0].line > 0


def test_script_injection_through_dispatch_input():
    rules = rules_of(
        HEAD.format(triggers="workflow_dispatch")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: ./run.sh ${{ inputs.target }}
"""
    )
    assert "WF003" in rules


def test_env_indirection_is_not_injection():
    rules = rules_of(
        HEAD.format(triggers="issues")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - name: label
        env:
          TITLE: ${{ github.event.issue.title }}
        run: gh issue comment --body "$TITLE"
"""
    )
    assert "WF003" not in rules


def test_write_all():
    rules = rules_of(
        HEAD.format(triggers="push")
        + """
permissions: write-all
jobs:
  a:
    runs-on: ubuntu-latest
    steps: [{run: echo}]
"""
    )
    assert "WF004" in rules


def test_missing_permissions_block():
    rules = rules_of(
        HEAD.format(triggers="push")
        + """
jobs:
  a:
    runs-on: ubuntu-latest
    steps: [{run: echo}]
"""
    )
    assert "WF005" in rules


def test_unpinned_action_in_oidc_job_escalates():
    rules = rules_of(
        HEAD.format(triggers="push")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    permissions: {id-token: write, contents: read}
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
"""
    )
    assert "WF006" in rules and "WF007" not in rules


def test_unpinned_action_elsewhere_is_a_note():
    findings = scan_text(
        HEAD.format(triggers="push")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
""",
        "t.yml",
    )
    hit = [f for f in findings if f.rule == "WF007"]
    assert hit and hit[0].severity == "note"


def test_sha_local_action_and_container_are_pinned():
    rules = rules_of(
        HEAD.format(triggers="push")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: ./local-action
      - uses: docker://alpine:3.20
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
"""
    )
    assert "WF006" not in rules and "WF007" not in rules


def test_self_hosted_runner_sequence_form():
    rules = rules_of(
        HEAD.format(triggers="pull_request")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: [self-hosted, linux, x64]
    steps: [{uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683}]
"""
    )
    assert "WF008" in rules


def test_continue_on_error_step_and_job():
    findings = scan_text(
        HEAD.format(triggers="push")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    continue-on-error: true
    steps:
      - run: make test
        continue-on-error: true
""",
        "t.yml",
    )
    assert [f.rule for f in findings].count("WF009") == 2


def test_continue_on_error_false_is_not_flagged():
    rules = rules_of(
        HEAD.format(triggers="push")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: make test
        continue-on-error: false
"""
    )
    assert "WF009" not in rules


def test_artifact_of_workspace_root():
    findings = scan_text(
        HEAD.format(triggers="push")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v4
        with:
          path: .
""",
        "t.yml",
    )
    assert "WF010" in [f.rule for f in findings]


def test_artifact_of_a_real_path_is_fine():
    rules = rules_of(
        HEAD.format(triggers="push")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v4
        with:
          path: dist/*.whl
"""
    )
    assert "WF010" not in rules


def test_workflow_level_oidc():
    rules = rules_of(
        HEAD.format(triggers="push")
        + """
permissions:
  id-token: write
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps: [{run: echo}]
"""
    )
    assert "WF011" in rules


def test_macos_job_without_timeout():
    rules = rules_of(
        HEAD.format(triggers="push")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: macos-latest
    steps: [{run: echo}]
"""
    )
    assert "WF012" in rules


def test_timeout_present_is_clean():
    rules = rules_of(
        HEAD.format(triggers="push")
        + """
permissions: {contents: read}
jobs:
  a:
    runs-on: windows-latest
    timeout-minutes: 10
    steps: [{run: echo}]
"""
    )
    assert "WF012" not in rules