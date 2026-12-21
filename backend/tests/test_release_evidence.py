import json
import sys

import pytest
from release_evidence import GATES, ROOT, check, main, matrix, unique

SHA = "1" * 40


@pytest.fixture
def complete():
    return {
        key: dict(
            sha=SHA,
            status="PASS",
            pr=ROOT + "pull/1",
            evidence=ROOT + "actions/runs/2",
            result="12 passed",
            risk="Only synthetic data",
            reviewer="test reviewer",
        )
        for key in GATES
    }


def test_all_pass(complete):
    assert check(complete, SHA) == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("sha", "2" * 40),
        ("status", "PENDING"),
        ("status", "FAIL"),
        ("status", "SKIP"),
        ("result", "skipped"),
        ("risk", " "),
        ("reviewer", None),
        ("evidence", ""),
        ("pr", ROOT + "pull/0"),
        ("evidence", "https://example.org"),
        ("evidence", ROOT + "blob/" + "2" * 40 + "/report"),
    ],
)
def test_reject_bad_record(complete, field, value):
    complete["C4-20"][field] = value
    assert any("C4-20" in err for err in check(complete, SHA))


def test_missing_gate_and_field(complete):
    del complete["C4-11"]["risk"]
    assert check(complete, SHA)
    del complete["C4-12"]
    with pytest.raises(ValueError):
        check(complete, SHA)


def test_no_duplicate_overwrite():
    with pytest.raises(ValueError, match="duplicate"):
        json.loads('{"status":"FAIL","status":"PASS"}', object_pairs_hook=unique)


def test_cli(monkeypatch, tmp_path, capsys, complete):
    monkeypatch.setattr(sys, "argv", ["check", SHA, "--init"])
    assert main() == 0
    blank = capsys.readouterr().out
    assert len(json.loads(blank)) == 28
    path = tmp_path / "example.json"
    monkeypatch.setattr(sys, "argv", ["check", SHA, "--check", str(path)])
    for content, code in [(blank, 1), ("{", 2), (json.dumps(complete), 0)]:
        path.write_text(content, encoding="utf-8")
        assert main() == code


@pytest.mark.parametrize("invalid", ["master", "a" * 7, "0" * 40])
def test_invalid_revision(invalid):
    with pytest.raises(ValueError):
        matrix(invalid)
