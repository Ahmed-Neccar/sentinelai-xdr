"""Exact-clock acceptance of sensor contact, action eligibility and policy history."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from app.api.v1 import cases, ingest
from app.models import IngestionJob, SensorRegistration
from app.notifications.health import health_snapshot
from sqlalchemy import text
from tests.test_response_workflow_api import ALL_CAPABILITIES, Sensor, _role

LIVE = "/api/v1/ingest/live"
REGISTRY = LIVE + "/sensors"
NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
AGES = (29, 30, 31, 44, 45, 46, -1, -60, -61, -3600, None)


def _enroll(owner):
    with owner.session() as db:
        _role(db, "ingestion_service")
        db.commit()
        assert int(db.scalar(text("SELECT current_setting('server_version_num')"))) >= 160000
        assert db.scalar(text(
            "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user"
        )) is False
    response = owner.client.post(
        REGISTRY + "/enrollment",
        headers=owner.headers["administrator"],
        json={"name": "Offline contact fixture"},
    )
    assert response.status_code == 201
    account = response.json()
    sensor = Sensor(owner.client, owner.slug, account["email"], account["password"])
    sensor.start(ALL_CAPABILITIES)
    case = owner.client.post(
        "/api/v1/cases", headers=owner.headers["administrator"], json={"title": "Offline contact"}
    )
    assert case.status_code == 201
    return sensor, case.json()["id"]


def _inventory(owner, sensor):
    response = owner.client.get(REGISTRY, headers=owner.headers["administrator"])
    assert response.status_code == 200
    (row,) = response.json()
    assert row["sensor_id"] == sensor.sensor_id
    return row


def _sessions(owner):
    response = owner.client.get(LIVE + "/sessions", headers=owner.headers["administrator"])
    assert response.status_code == 200
    return {row["id"]: row for row in response.json()}


def _action_eligible(owner, case_id, sensor):
    response = owner.client.get(
        f"/api/v1/cases/{case_id}", headers=owner.headers["administrator"]
    )
    assert response.status_code == 200
    (row,) = response.json()["response_recommendation"]["enforcing_sensors"]
    assert row["sensor_id"] == sensor.sensor_id
    return row["online"]


def _age(owner, sensor, age):
    stamp = NOW - timedelta(seconds=age) if age is not None else None
    with owner.session() as db:
        registration = db.get(SensorRegistration, UUID(sensor.sensor_id))
        job = db.get(IngestionJob, UUID(sensor.job_id))
        registration.last_seen_at = stamp
        job.last_heartbeat_at = stamp
        db.commit()


def test_sensor_contact_thresholds_pg(tenant, other_tenant, monkeypatch):
    # Freeze only receipt-time readers; real Ed25519 proofs still use their wall clock.
    clock = [NOW - timedelta(minutes=2)]

    class FixedDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock[0].astimezone(tz) if tz else clock[0].replace(tzinfo=None)

    monkeypatch.setattr(ingest, "datetime", FixedDateTime)
    monkeypatch.setattr(cases, "datetime", FixedDateTime)
    observations = []
    devices = []
    for owner in (tenant, other_tenant):
        sensor, case_id = _enroll(owner)
        devices.append(sensor)
        admin = owner.headers["administrator"]
        policy = {"batch_size": 5, "flush_seconds": 3}
        assigned = owner.client.put(
            f"{REGISTRY}/{sensor.sensor_id}/policy", headers=admin, json=policy
        )
        assert assigned.status_code == 200
        row = _inventory(owner, sensor)
        assert row["policy_applied_at"] is None
        ack = {**policy, "revision": row["policy_revision"]}
        hb = sensor.post(f"{LIVE}/{sensor.job_id}/heartbeat", {"applied_policy": ack})
        assert hb.status_code == 200
        confirmed = _inventory(owner, sensor)["policy_applied_at"]
        assert confirmed

        clock[0] = NOW
        actual, expected = [], []
        for age in AGES:
            _age(owner, sensor, age)
            row = _inventory(owner, sensor)
            sessions = _sessions(owner)
            assert set(sessions) == {sensor.job_id}
            session = sessions[sensor.job_id]
            eligible = _action_eligible(owner, case_id, sensor)
            with owner.session() as db:
                overview = health_snapshot(db, NOW)["sensors"]["online"]
            valid = age is not None and 0 <= age <= 30
            action = age is not None and 0 <= age <= 45
            health = int(age is not None and 0 <= age < 30)
            connection = "online" if valid else "never_seen" if age is None else "offline"
            actual.append((age, row["connection"], session["state"], eligible, overview))
            expected.append((age, connection, "online" if valid else "stale", action, health))
            # A verified receipt remains historical evidence, not live connectivity.
            assert row["policy_applied_at"] == confirmed
        print("AI02 contact PG: age, registration, session, action, overview", actual)
        observations.append((actual, expected))

        # Only a genuinely finished previous session is used here; stale replacement
        # fencing is separately owned by #279. Its old ACK cannot re-confirm a new job.
        _age(owner, sensor, 0)
        old_job = sensor.job_id
        assert sensor.post(f"{LIVE}/{old_job}/finish", {}).status_code == 200
        sensor.start(ALL_CAPABILITIES)
        assert sensor.job_id != old_job
        row = _inventory(owner, sensor)
        assert row["connection"] == "online" and row["policy_applied_at"] is None
        assert _sessions(owner)[old_job]["state"] == "stopped"
        assert _sessions(owner)[sensor.job_id]["state"] == "online"
        assert sensor.post(
            f"{LIVE}/{old_job}/heartbeat", {"applied_policy": ack}
        ).status_code == 409
        assert _inventory(owner, sensor)["policy_applied_at"] is None
        assert sensor.post(
            f"{LIVE}/{sensor.job_id}/heartbeat", {"applied_policy": ack}
        ).status_code == 200
        assert _inventory(owner, sensor)["policy_applied_at"]
        clock[0] = NOW - timedelta(minutes=2)

    foreign_attempt = devices[1].post(f"{LIVE}/{devices[0].job_id}/heartbeat", {})
    assert foreign_attempt.status_code == 404
    with other_tenant.session() as db:
        assert db.get(SensorRegistration, UUID(devices[0].sensor_id)) is None
    for actual, expected in observations:
        assert actual == expected


def test_rotated_identity_is_not_current_contact_pg(tenant):
    sensor, case_id = _enroll(tenant)
    row = _inventory(tenant, sensor)
    assert row["identity_verified"] is True and row["connection"] == "online"
    policy = {"batch_size": 5, "flush_seconds": 3}
    assert tenant.client.put(
        f"{REGISTRY}/{sensor.sensor_id}/policy",
        headers=tenant.headers["administrator"], json=policy,
    ).status_code == 200
    revision = _inventory(tenant, sensor)["policy_revision"]
    assert sensor.post(f"{LIVE}/{sensor.job_id}/heartbeat", {
        "applied_policy": {**policy, "revision": revision},
    }).status_code == 200
    assert _inventory(tenant, sensor)["policy_applied_at"]
    rotated = tenant.client.post(
        f"{REGISTRY}/{sensor.sensor_id}/rotate-credential",
        headers=tenant.headers["administrator"],
        json={"password": f"Synthetic-{uuid4()}"},
    )
    assert rotated.status_code == 200
    row = _inventory(tenant, sensor)
    assert row["identity_verified"] is False
    assert row["policy_applied_at"] is None
    assert _sessions(tenant)[sensor.job_id]["state"] == "stopped"
    actual = (row["connection"], _action_eligible(tenant, case_id, sensor))
    print("AI02 rotated identity:", actual)
    assert actual == ("offline", False)
