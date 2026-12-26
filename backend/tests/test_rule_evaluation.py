from uuid import uuid4

from app.detection import run
from app.models import IngestionJob
from sqlalchemy.orm import Session, make_transient_to_detached


def test_rule_evaluation_is_versioned_and_not_carried_over_after_disable(monkeypatch):
    tenant = uuid4()
    db = Session(info={"organization_id": tenant})
    job = IngestionJob(id=uuid4(), organization_id=tenant, stats={"accepted": 2})
    make_transient_to_detached(job)
    db.add(job)
    spec = {
        "rule_id": "test",
        "version": 3,
        "threshold": 3,
        "match": {"event_type": "net.conn"},
    }
    rows = [{"event_type": "net.conn"}, {"event_type": "process.start"}]
    monkeypatch.setattr(db, "scalar", lambda _: uuid4())
    monkeypatch.setattr(run, "load_detection_window", lambda *_: rows)
    monkeypatch.setattr(run, "load_enabled_specs", lambda *_: [spec])
    monkeypatch.setattr(run, "evaluate_spec", lambda *_: [])
    monkeypatch.setattr(run, "shadow", lambda *_: ({}, []))
    assert run.run_detection_for_job(db, job.id) == 0
    (row,) = job.stats["rule_evaluation"]
    assert row["elapsed_ns"] >= 0
    assert (row["rule_id"], row["version"], row["events"], row["matches"]) == ("test", 3, 1, 0)
    monkeypatch.setattr(run, "load_enabled_specs", lambda *_: [])
    assert run.run_detection_for_job(db, job.id) == 0
    assert job.stats["rule_evaluation"] == []
    assert job.stats["accepted"] == 2
    db.close()
