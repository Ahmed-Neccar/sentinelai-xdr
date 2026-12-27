"""C2-07: signed device heartbeat receives only its own administrator-assigned policy."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from app.models import AuditLog, SecurityEvent, SensorRegistration
from sqlalchemy import select
from tests.test_response_workflow_api import Sensor, _role


def test_signed_sensor_replay_across_sessions_and_tenants(tenant, other_tenant):
    record = {
        "event_time": "2026-12-01T01:02:03Z",
        "event_type": "net.conn",
        "dedup_key": "synthetic-spool-replay",
    }

    def enroll(owner):
        with owner.session() as db:
            _role(db, "ingestion_service")
            db.commit()
        response = owner.client.post(
            "/api/v1/ingest/live/sensors/enrollment",
            headers=owner.headers["administrator"],
            json={"name": "Synthetic replay"},
        )
        assert response.status_code == 201, response.text
        account = response.json()
        device = Sensor(owner.client, owner.slug, account["email"], account["password"])
        device.start([])
        return device

    def submit(device, accepted, duplicates):
        response = device.post(f"/api/v1/ingest/live/{device.job_id}/events", {"events": [record]})
        assert response.status_code == 202, response.text
        assert (response.json()["accepted"], response.json()["duplicates"]) == (
            accepted,
            duplicates,
        )

    def stored(owner):
        with owner.session() as db:
            row = db.scalars(
                select(SecurityEvent).where(SecurityEvent.dedup_key == record["dedup_key"])
            ).one()
            return row.id, row.event_time

    sensor = enroll(tenant)
    submit(sensor, 1, 0)
    first = stored(tenant)
    previous_job = sensor.job_id
    finished = sensor.post(f"/api/v1/ingest/live/{previous_job}/finish", {})
    assert finished.status_code == 200
    sensor.start([])
    assert sensor.job_id != previous_job
    submit(sensor, 0, 1)
    assert stored(tenant) == first
    different = enroll(other_tenant)
    submit(different, 1, 0)
    assert stored(other_tenant)[0] != first[0]


def test_fleet_policy_scope_and_reconnect(tenant, other_tenant):
    registry = "/api/v1/ingest/live/sensors"

    def enroll(owner):
        with owner.session() as db:
            _role(db, "ingestion_service")
            db.commit()
        identity = owner.client.post(
            registry + "/enrollment",
            headers=owner.headers["administrator"],
            json={"name": "Synthetic device"},
        )
        assert identity.status_code == 201, identity.text
        account = identity.json()
        sensor = Sensor(owner.client, owner.slug, account["email"], account["password"])
        sensor.start([])
        sensor.heartbeat()
        return sensor

    sensor, other = enroll(tenant), enroll(other_tenant)
    client, admin = tenant.client, tenant.headers["administrator"]
    path = f"{registry}/{sensor.sensor_id}/policy"
    payload = {"batch_size": 7, "flush_seconds": 2}
    assert client.put(path, headers=tenant.headers["analyst"], json=payload).status_code == 403
    assert (
        client.put(path, headers=other_tenant.headers["administrator"], json=payload).status_code
        == 404
    )
    assert client.put(path, headers=admin, json={**payload, "batch_size": 101}).status_code == 422

    assigned = client.put(path, headers=admin, json=payload)
    assert assigned.status_code == 200
    expected = {**payload, "sensor_id": sensor.sensor_id}
    assert assigned.json() == expected

    def inventory(owner):
        response = owner.client.get(registry, headers=owner.headers["administrator"])
        assert response.status_code == 200
        (row,) = response.json()
        return row

    row = inventory(tenant)
    assert row["sensor_id"] == sensor.sensor_id
    assert row["sensor_version"] == "test"
    assert row["connection"] == "online"
    assert row["delivery_policy"] == expected
    assert inventory(other_tenant)["sensor_id"] == other.sensor_id
    assert inventory(other_tenant)["delivery_policy"] is None
    assert client.get(registry, headers=tenant.headers["analyst"]).status_code == 403

    def heartbeat(device):
        response = device.post(f"/api/v1/ingest/live/{device.job_id}/heartbeat", {})
        assert response.status_code == 200, response.text
        return response.json()["delivery_policy"]

    assert heartbeat(sensor) == expected
    assert heartbeat(other) is None
    with tenant.session() as db:
        registration = db.scalar(
            select(SensorRegistration).where(SensorRegistration.sensor_id == UUID(sensor.sensor_id))
        )
        registration.last_seen_at = datetime.now(UTC) - timedelta(seconds=31)
        db.commit()
    assert inventory(tenant)["connection"] == "offline"
    assert heartbeat(sensor) == expected
    assert inventory(tenant)["connection"] == "online"

    with tenant.session() as db:
        audit = db.scalars(
            select(AuditLog).where(AuditLog.action == "sensor.policy_assigned")
        ).one()
        assert audit.target_id == sensor.sensor_id and audit.details == payload
    with other_tenant.session() as db:
        assert not db.scalars(
            select(AuditLog).where(AuditLog.action == "sensor.policy_assigned")
        ).all()
