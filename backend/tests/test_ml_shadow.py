import hashlib
from uuid import uuid4

import pytest
from app.detection import run
from app.detection.ml import infer
from app.detection.ml.train import train_from_events
from app.models import IngestionJob
from sqlalchemy.orm import Session, make_transient_to_detached


@pytest.fixture
def tenant(monkeypatch, tmp_path):
    monkeypatch.delenv("ML_LAB_BASELINE", raising=False)
    monkeypatch.setattr(infer.settings, "ml_scoring_enabled", True)
    monkeypatch.setattr(infer.settings, "ml_artifact_dir", str(tmp_path))
    return uuid4()


def test_lab_job_is_shadow_only(tenant, monkeypatch):
    monkeypatch.setenv("ML_LAB_BASELINE", "1")
    monkeypatch.setattr(infer.settings, "sentinel_env", "development")
    db = Session(info={"organization_id": tenant})
    job = IngestionJob(id=uuid4(), organization_id=tenant, stats={"accepted": 5})
    make_transient_to_detached(job)
    db.add(job)

    def window(db, job_id, lookback, batch):
        batch.extend(
            dict(id=uuid4(), organization_id=tenant, host_id="sample", event_type="auth.failure")
            for _ in range(5)
        )
        return batch

    monkeypatch.setattr(db, "scalar", lambda _: uuid4())
    monkeypatch.setattr(run, "load_detection_window", window)
    monkeypatch.setattr(run, "load_enabled_specs", lambda *_: [])
    assert run.run_detection_for_job(db, job.id) == 0
    assert job.stats["ml_shadow"]["anomalies"] == 1
    assert job.stats["accepted"] == 5 and not db.new


def test_signed_input_boundary(tenant, tmp_path, monkeypatch):
    import joblib

    root = tmp_path / str(tenant)
    train_from_events(
        [dict(host_id=str(i), event_type="net.conn") for i in range(30) for _ in range(i + 1)],
        str(root),
    )
    manifest = root / "isolation_forest.json"
    events = [
        dict(organization_id=uuid4(), host_id="foreign"),
        dict(organization_id=tenant, host_id="local"),
    ] * 300
    assert infer.shadow(events, tenant)[0]["status"] == "untrusted"
    monkeypatch.setenv(
        "ML_MANIFEST_SHA256_" + tenant.hex.upper(),
        hashlib.sha256(manifest.read_bytes()).hexdigest(),
    )
    stats, _ = infer.shadow(events, tenant)
    assert stats["status"] == "scored"
    assert stats["entities"] == 1 and stats["events"] == 256 and stats["truncated"]
    assert "local" not in str(stats) and "foreign" not in str(stats)
    monkeypatch.setattr(joblib, "load", lambda *_: pytest.fail("unverified load"))
    (root / "isolation_forest.joblib").write_bytes(b"changed")
    assert infer.shadow(events, tenant)[0]["status"] == "invalid"
    manifest.write_bytes(b"{}")
    assert infer.shadow(events, tenant)[0]["status"] == "invalid"


def test_pipeline(tenant, monkeypatch):
    db = Session(info={"organization_id": tenant})
    job = IngestionJob(id=uuid4(), organization_id=tenant, stats={"accepted": 1})
    make_transient_to_detached(job)
    db.add(job)
    monkeypatch.setattr(db, "scalar", lambda _: uuid4())
    monkeypatch.setattr(run, "load_detection_window", lambda *_: [])
    monkeypatch.setattr(run, "load_enabled_specs", lambda *_: [])
    monkeypatch.setenv("ML_MANIFEST_SHA256_" + tenant.hex.upper(), "0" * 64)
    assert run.run_detection_for_job(db, job.id) == 0
    assert job.stats == {"accepted": 1, "ml_shadow": {"status": "missing"}}
    monkeypatch.setattr(run, "shadow", lambda *_: ({"status": "scored"}, [{"score": -1}]))
    assert run.run_detection_for_job(db, job.id) == 0
    assert job.stats["ml_shadow"]["status"] == "scored"
    assert not db.new
    monkeypatch.setattr(infer, "_evaluate", lambda *_: 1 / 0)
    monkeypatch.setattr(run, "shadow", infer.shadow)
    assert run.run_detection_for_job(db, job.id) == 0
    assert job.stats["ml_shadow"]["status"] == "error"


def test_only_current_batch_enters_shadow(monkeypatch):
    from datetime import UTC, datetime
    from types import SimpleNamespace

    rows = [SimpleNamespace(current_batch=i > 0, id=i) for i in range(600)]
    db = SimpleNamespace(execute=lambda query: rows)
    monkeypatch.setattr(run, "window_row_to_dict", lambda row: {"id": row.id})
    batch = []
    window = run.load_detection_window(db, uuid4(), datetime.now(UTC), batch)
    assert len(window) == 600
    assert batch == window[1 : infer.MAX_EVENTS + 2]
