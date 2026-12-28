"""Independent #288: fractional and differing receipt times, disposable PG."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from app.api.v1 import cases, ingest
from app.models import IngestionJob, SensorRegistration
from app.notifications.health import health_snapshot
from tests.test_sensor_contact_thresholds_pg import (
    _action_eligible,
    _enroll,
    _inventory,
    _sessions,
)

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)


def test_independent_registry_session_and_action_receipt_times(tenant, other_tenant, monkeypatch):
    devices = [(owner, *_enroll(owner)) for owner in (tenant, other_tenant)]

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.astimezone(tz) if tz else NOW.replace(tzinfo=None)

    monkeypatch.setattr(ingest, "datetime", Frozen)
    monkeypatch.setattr(cases, "datetime", Frozen)
    fixtures = [
        (29_999, 30_001, "online", "stale", True, 0),
        (30_001, 29_999, "offline", "online", True, 1),
        (45_001, 30_000, "offline", "online", False, 0),
        (-1, 0, "offline", "online", False, 1),
        (0, -1, "online", "stale", True, 0),
    ]
    for index, (owner, sensor, case_id) in enumerate(devices):
        other = devices[1 - index][1]
        for age_registry, age_job, connection, session_state, eligible, health in fixtures:
            with owner.session() as db:
                registration = db.get(SensorRegistration, UUID(sensor.sensor_id))
                job = db.get(IngestionJob, UUID(sensor.job_id))
                assert db.get(SensorRegistration, UUID(other.sensor_id)) is None
                assert db.get(IngestionJob, UUID(other.job_id)) is None
                registration.last_seen_at = NOW - timedelta(milliseconds=age_registry)
                job.last_heartbeat_at = NOW - timedelta(milliseconds=age_job)
                db.commit()
            assert _inventory(owner, sensor)["connection"] == connection
            assert _sessions(owner)[sensor.job_id]["state"] == session_state
            assert _action_eligible(owner, case_id, sensor) is eligible
            with owner.session() as db:
                assert health_snapshot(db, NOW)["sensors"]["online"] == health
