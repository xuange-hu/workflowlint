"""CLI contract: exit codes, SARIF shape, and the shipped fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from workflowlint.cli import main
from workflowlint.rules import REGISTRY

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def test_rules_command_lists_every_rule(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    for rule_id in REGISTRY:
        assert rule_id in out


def test_rules_json(capsys):
    assert main(["rules", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) == len(REGISTRY)
    assert {d["id"] for d in data} == set(REGISTRY)


def test_missing_path_is_exit_2(capsys):
    assert main(["scan", "/nope/does/not/exist"]) == 2
    assert "no such file" in capsys.readouterr().err


def test_clean_fixture_passes(capsys):
    assert main(["scan", str(FIXTURES / "good")]) == 0
    assert "clean" in capsys.readouterr().out


def test_bad_fixtures_fail_on_error(capsys):
    assert main(["scan", str(FIXTURES / "bad"), "--fail-on", "error"]) == 1


def test_fail_on_none_never_fails(capsys):
    assert main(["scan", str(FIXTURES / "bad"), "--fail-on", "none"]) == 0


def test_fail_on_note_catches_the_notes(capsys):
    assert main(["scan", str(FIXTURES / "good"), "--fail-on", "note"]) == 0
    assert main(["scan", str(FIXTURES / "bad"), "--fail-on", "note"]) == 1


def test_sarif_has_unique_rules_and_matching_results(tmp_path, capsys):
    out = tmp_path / "wf.sarif"
    main(["scan", str(FIXTURES / "bad"), "--sarif", str(out), "--fail-on", "none"])
    sarif = json.loads(out.read_text())
    run = sarif["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert len(rule_ids) == len(set(rule_ids)), "GitHub rejects duplicate rule ids"
    results = run["results"]
    assert results
    for r in results:
        assert r["ruleId"] in rule_ids
        assert r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_sarif_to_stdout(capsys):
    main(["scan", str(FIXTURES / "bad"), "--sarif", "-", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert json.loads(out)["version"] == "2.1.0"


def test_json_report(capsys):
    main(["scan", str(FIXTURES / "bad"), "--json", "--fail-on", "none"])
    report = json.loads(capsys.readouterr().out)
    assert report["counts"]["error"] >= 3
    assert report["files"]


@pytest.mark.parametrize(
    "fixture,expected",
    [
        ("bad/pr-target.yml", {"WF001", "WF003", "WF004"}),
        ("bad/deploy.yml", {"WF002", "WF006", "WF010"}),
        ("bad/selfhosted.yml", {"WF008", "WF011"}),
        ("bad/broken.yml", {"WF000"}),
    ],
)
def test_each_fixture_provokes_its_rules(fixture, expected, capsys):
    main(["scan", str(FIXTURES / fixture), "--json", "--fail-on", "none"])
    report = json.loads(capsys.readouterr().out)
    got = {f["rule"] for f in report["findings"]}
    assert expected <= got


def test_every_finding_has_a_line(capsys):
    main(["scan", str(FIXTURES / "bad"), "--json", "--fail-on", "none"])
    report = json.loads(capsys.readouterr().out)
    assert all(f["line"] >= 1 for f in report["findings"])