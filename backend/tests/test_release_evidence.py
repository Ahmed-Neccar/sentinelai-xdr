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
            evidence=ROOT + f"blob/{SHA}/report",
            result="12 passed, 0 failed, 0 skipped",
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


@pytest.mark.parametrize("result", [
    "PASS", "0 passed, 0 failed, 0 skipped", "1 failed", "12 passed",
    "689 passed, 0 failed, 6 skipped", "3 passed, 1 failed, 0 skipped",
    "1 passed, 0 failed, 0 skipped, 1 deselected",
    "disabled", "healthy", "simulation only", "mock model",
])
def test_pass_needs_complete_counts(complete, result):
    complete["C4-08"]["result"] = result
    assert "C4-08: incomplete result" in check(complete, SHA)


def test_actions_requires_matching_run(complete, tmp_path, monkeypatch, capsys):
    # A green QA wrapper is still a different revision from the candidate.
    row = complete["C4-08"]
    row["evidence"] = ROOT + "actions/runs/2"
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(complete), encoding="utf-8")
    args = ["check", SHA, "--check", str(path)]
    monkeypatch.setattr(sys, "argv", args)
    assert main() == 1
    assert "C4-08: missing or mismatched run" in capsys.readouterr().err

    run = dict(id=2, repository={"full_name": "Ahmed-Neccar/sentinelai-xdr"},
               head_sha=SHA, status="completed", conclusion="success")
    export = tmp_path / "runs.json"
    monkeypatch.setattr(sys, "argv", [*args, "--runs", str(export)])
    for change in (
        {"head_sha": "2" * 40}, {"head_sha": SHA[:7]}, {"id": 3},
        {"repository": {"full_name": "other/project"}}, {"status": "in_progress"},
        {"conclusion": "failure"}, {"conclusion": "skipped"}, {"conclusion": None},
    ):
        export.write_text(json.dumps([{**run, **change}]), encoding="utf-8")
        assert main() == 1
        assert "C4-08: missing or mismatched run" in capsys.readouterr().err
    for data in (None, {}, [run, run], [None], [{"id": True}]):
        export.write_text(json.dumps(data), encoding="utf-8")
        assert main() == 2
    export.write_text(json.dumps([run]), encoding="utf-8")
    assert main() == 0
    assert "No runtime or release approval" in capsys.readouterr().out


@pytest.mark.parametrize(
    "field, suffix",
    [
        ("pr", "pull/1٢"),
        ("pr", "pull/1４"),
        ("evidence", "pull/1٢#issuecomment-23"),
        ("evidence", "issues/12#issuecomment-2٣"),
        ("evidence", "pull/12#issuecomment-2４"),
        ("evidence", f"blob/{SHA}/docs/../report.md"),
        ("evidence", f"blob/{SHA}/docs/./report.md"),
        ("evidence", f"blob/{SHA}/docs//report.md"),
        ("evidence", f"blob/{SHA}/docs/report.md/"),
        ("evidence", f"blob/{SHA}/%2e%2e/report.md"),
        ("evidence", f"blob/{SHA}/docs%2Freport.md"),
        ("evidence", f"blob/{SHA}/docs%5Creport.md"),
        ("evidence", f"blob/{SHA}/docs\\report.md"),
        ("evidence", f"blob/{SHA}/docs/%zz.md"),
        ("evidence", f"blob/{SHA}/docs/%00.md"),
        ("evidence", f"blob/{SHA}/docs/%FF.md"),
    ],
)
def test_noncanonical_evidence_link(complete, field, suffix):
    complete["C4-08"][field] = ROOT + suffix
    message = "invalid PR" if field == "pr" else "invalid evidence link"
    assert f"C4-08: {message}" in check(complete, SHA)


@pytest.mark.parametrize(
    "suffix",
    [
        "pull/123#issuecomment-456",
        "issues/123#issuecomment-789",
        f"blob/{SHA}/.github/workflows/ci.yml",
        f"blob/{SHA}/docs/rapor%20dosyasi.md",
        f"blob/{SHA}/docs/%C3%BCr%C3%BCn.md",
        f"blob/{SHA}/docs/a%23b.md",
        f"blob/{SHA}/docs/a+b.md",
    ],
)
def test_canonical_evidence_link(complete, suffix):
    complete["C4-08"]["evidence"] = ROOT + suffix
    assert check(complete, SHA) == []
