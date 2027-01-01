"""Guard the dependency audit's production and optional/build coverage contracts."""
from pathlib import Path

import yaml


def _workflow():
    path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "security.yml"
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)  # noqa: S506


def test_locked_python_and_optional_ml_are_all_audited() -> None:
    jobs = _workflow()["jobs"]
    locked = [step["run"] for step in jobs["python"]["steps"] if "run" in step]
    assert any("backend/requirements.lock" in cmd and "--require-hashes" in cmd for cmd in locked)
    assert any(
        "sensor/requirements.lock" in cmd and "--require-hashes" in cmd and "--no-deps" in cmd
        for cmd in locked
    )

    ml = jobs["python-optional-ml"]
    assert set(ml["strategy"]["matrix"]["os"]) == {"ubuntu-latest", "windows-latest"}
    assert ml["strategy"]["fail-fast"] == "false"
    audit = next(
        step for step in ml["steps"] if "backend/requirements-ml.txt" in step.get("run", "")
    )
    cmd = audit["run"]
    assert cmd.startswith("pip-audit --requirement ")
    assert "--strict" in cmd
    assert "--no-deps" not in cmd
    assert "--disable-pip" not in cmd
    assert "continue-on-error" not in ml
    assert "continue-on-error" not in audit


def test_frontend_production_and_build_graph_are_audited() -> None:
    npm = _workflow()["jobs"]["npm"]
    steps = npm["steps"]
    assert any(step.get("run") == "npm audit --omit=dev" for step in steps)
    full = next(step for step in steps if step.get("run") == "npm audit --include=dev")
    assert "!cancelled()" in full["if"]
    assert "continue-on-error" not in npm
    assert "continue-on-error" not in full


def test_audit_runs_on_workflow_and_dependency_changes() -> None:
    triggers = _workflow()["on"]
    for event in ("pull_request", "push"):
        paths = triggers[event]["paths"]
        assert ".github/workflows/security.yml" in paths
        assert "backend/requirements*" in paths
        assert "sensor/requirements*" in paths
        assert "frontend/package*.json" in paths
    assert triggers["schedule"]
