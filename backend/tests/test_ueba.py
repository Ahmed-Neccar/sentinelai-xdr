from datetime import UTC, datetime, timedelta
from uuid import uuid4

from app.detection.ml import ueba

NOW = datetime(2026, 1, 1, tzinfo=UTC)
TENANT = uuid4()


def row(age=0, action="login", **changes):
    return dict(
        dict(
            id=uuid4(),
            organization_id=TENANT,
            event_time=NOW - timedelta(minutes=age),
            username="synthetic-a",
            host_id="synthetic-b",
            event_type=action,
        ),
        **changes,
    )


def test_prior_only_and_tenant_boundary():
    batch = [row(1, "export") for _ in range(6)]
    history = [row(91) for _ in range(4)]
    noise = [row(92), row(1), row(0), row(5, organization_id=uuid4())]
    assert ueba.summarize(history + noise + batch, batch, TENANT, NOW)["status"] == "cold_start"
    history.append(row(3))
    result = ueba.summarize(history + noise + batch, batch, TENANT, NOW)
    assert result["history_events"] == 5
    assert result["reasons"] == {
        f"new_{kind}_event_type": 6 for kind in ("user", "device", "organization")
    }
    assert "synthetic" not in str(result)
    assert ueba.summarize(history, batch, uuid4(), NOW)["status"] == "outside_window"


def test_independent_profiles():
    history = [row(20) for _ in range(5)] + [row(20, "export", username="other") for _ in range(5)]
    result = ueba.summarize(
        history, [row(15, "export"), row(host_id="unknown"), row(16), row(-1)], TENANT, NOW
    )
    assert result["reasons"] == {"new_user_event_type": 1}
    assert result["cold"] == {"device": 1}
    assert result["evaluated"] == {"user": 2, "device": 1}


def test_limits():
    assert ueba.summarize([{}] * 8193, [row()], TENANT, NOW)["status"] == "capacity"
    assert ueba.summarize([], [{}] * 513, TENANT, NOW)["status"] == "capacity"


def test_job_summary(monkeypatch):
    from app.detection import run
    from app.models import IngestionJob
    from sqlalchemy.orm import Session, make_transient_to_detached

    now = datetime.now(UTC)
    history = [row(event_time=now - timedelta(minutes=20)) for _ in range(5)]
    current = row(event_time=now, action="export")

    def window(db, job_id, lookback, batch):
        batch.append(current)
        return [*history, current]

    monkeypatch.setattr(run.settings, "ml_scoring_enabled", True)
    monkeypatch.setattr(run, "shadow", lambda *_: ({"status": "missing"}, []))
    monkeypatch.setattr(run, "load_detection_window", window)
    monkeypatch.setattr(run, "load_enabled_specs", lambda *_: [])
    with Session(info={"organization_id": TENANT}) as db:
        job = IngestionJob(id=uuid4(), organization_id=TENANT, stats={"accepted": 1})
        make_transient_to_detached(job)
        db.add(job)
        monkeypatch.setattr(db, "scalar", lambda _: current["id"])
        assert run.run_detection_for_job(db, job.id) == 0
        assert job.stats["accepted"] == 1
        assert job.stats["ml_shadow"]["status"] == "missing"
        assert job.stats["ml_shadow"]["ueba"]["reasons"]["new_device_event_type"] == 1


def test_rebuild_after_reopen(tmp_path):
    import sqlite3
    from contextlib import closing

    path = tmp_path / "synthetic.db"
    other = uuid4()
    with closing(sqlite3.connect(path)) as db:
        db.execute(
            "CREATE TABLE events (id, organization_id, event_time, event_type, username, host_id)"
        )
        for tenant, action in [(TENANT, "login"), (other, "export")]:
            for _ in range(5):
                db.execute(
                    "INSERT INTO events VALUES (?,?,?,?,?,?)",
                    (
                        str(uuid4()),
                        str(tenant),
                        (NOW - timedelta(minutes=10)).isoformat(),
                        action,
                        "a",
                        "b",
                    ),
                )
        db.commit()
    with closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        history = [dict(item) for item in db.execute("SELECT * FROM events")]
    for event in history:
        event["event_time"] = datetime.fromisoformat(event["event_time"])
    for tenant, count in [(TENANT, 3), (other, 0)]:
        batch = [row(action="export", username="a", host_id="b", organization_id=str(tenant))]
        result = ueba.summarize(history, batch, str(tenant), NOW)
        assert result["history_events"] == 5
        assert len(result["reasons"]) == count
