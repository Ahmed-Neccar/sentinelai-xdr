"""AI-02 #186: offline signed-policy acceptance on migrated PostgreSQL."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from app.db.session import engine
from app.models import AuditLog, DataSource, IngestionJob, SecurityEvent, SensorRegistration
from sqlalchemy import event, func, select, text, update
from tests.test_response_workflow_api import Sensor, _role

LIVE = "/api/v1/ingest/live"
REGISTRY = LIVE + "/sensors"
POLICY = {"batch_size": 7, "flush_seconds": 3}


def enroll(owner):
    with owner.session() as db:
        _role(db, "ingestion_service")
        db.commit()
    reply = owner.client.post(
        REGISTRY + "/enrollment",
        headers=owner.headers["administrator"],
        json={"name": "Offline policy fixture"},
    )
    assert reply.status_code == 201
    account = reply.json()
    sensor = Sensor(owner.client, owner.slug, account["email"], account["password"])
    sensor.start([])
    return sensor


def inventory(owner, sensor):
    reply = owner.client.get(REGISTRY, headers=owner.headers["administrator"])
    assert reply.status_code == 200
    return next(row for row in reply.json() if row["sensor_id"] == sensor.sensor_id)


def assign(owner, device):
    reply = owner.client.put(
        f"{REGISTRY}/{device.sensor_id}/policy",
        headers=owner.headers["administrator"],
        json=POLICY,
    )
    assert reply.status_code == 200
    assert reply.json() == {**POLICY, "sensor_id": device.sensor_id}
    row = inventory(owner, device)
    assert row["identity_verified"] is True
    assert row["policy_applied_at"] is None
    return {**POLICY, "revision": row["policy_revision"]}


def snapshot(owner, device):
    with owner.session() as db:
        registration = db.get(SensorRegistration, UUID(device.sensor_id))
        source = db.get(DataSource, registration.data_source_id)
        audits = db.scalar(
            select(func.count()).select_from(AuditLog).where(
                AuditLog.action == "sensor.policy_applied",
                AuditLog.target_id == device.sensor_id,
            )
        )
        return (
            registration.last_request_counter,
            registration.last_seen_at,
            source.config.get("policy_applied_at"),
            audits,
        )


def age_contact(owner, device):
    stale = datetime.now(UTC) - timedelta(seconds=90)
    with owner.session() as db:
        db.get(SensorRegistration, UUID(device.sensor_id)).last_seen_at = stale
        db.get(IngestionJob, UUID(device.job_id)).last_heartbeat_at = stale
        db.commit()
    assert inventory(owner, device)["connection"] == "offline"


def test_signed_policy_identity_and_ack_matrix(tenant, other_tenant):
    with tenant.session() as db:
        assert db.scalar(text("SELECT current_setting('server_version_num')")) is not None
    first, second, foreign = enroll(tenant), enroll(tenant), enroll(other_tenant)
    path = f"{LIVE}/{first.job_id}/heartbeat"
    ack = assign(tenant, first)
    before = snapshot(tenant, first)
    second_before = snapshot(tenant, second)
    foreign_before = snapshot(other_tenant, foreign)
    assert before[2:] == (None, 0)

    # Signed contact without matching applied revision/values is not an application.
    for body in (
        {},
        {"applied_policy": dict(ack, revision=str(uuid4()))},
        {"applied_policy": dict(ack, batch_size=8)},
        {"applied_policy": dict(ack, flush_seconds=4)},
    ):
        reply = first.post(path, body)
        assert reply.status_code == 200
        assert reply.json()["policy_revision"] == ack["revision"]
        assert inventory(tenant, first)["policy_applied_at"] is None
        assert snapshot(tenant, first)[2:] == (None, 0)

    before = snapshot(tenant, first)
    assert before[0] > 0 and before[1] is not None
    assert first.post(path, {"applied_policy": dict(ack, batch_size=True)}).status_code == 422
    assert second.post(path, {"applied_policy": ack}).status_code == 404
    assert foreign.post(path, {"applied_policy": ack}).status_code == 404
    unsigned = tenant.client.post(
        path, headers=tenant.headers["administrator"], json={"applied_policy": ack}
    )
    assert unsigned.status_code == 200
    assert snapshot(tenant, first) == before
    assert snapshot(tenant, second) == second_before
    assert snapshot(other_tenant, foreign) == foreign_before

    reply = first.post(path, {"applied_policy": ack})
    assert reply.status_code == 200
    confirmed = snapshot(tenant, first)
    assert confirmed[0] > before[0] and confirmed[1] >= before[1]
    assert confirmed[2] is not None and confirmed[3] == 1
    row = inventory(tenant, first)
    assert row["connection"] == "online"
    assert row["policy_applied_at"] == confirmed[2]
    assert row["policy_revision"] == ack["revision"]

    # The exact signed request cannot refresh contact or create another ACK.
    replay = tenant.client.post(path, content=reply.request.content, headers=reply.request.headers)
    assert replay.status_code == 409
    assert snapshot(tenant, first) == confirmed
    tampered_headers = dict(reply.request.headers)
    tampered_headers["x-sentinel-sensor-id"] = second.sensor_id
    assert tenant.client.post(
        path, content=reply.request.content, headers=tampered_headers
    ).status_code == 401
    assert snapshot(tenant, first) == confirmed
    assert first.post(path, {"applied_policy": ack}).status_code == 200
    repeated = snapshot(tenant, first)
    assert repeated[0] > confirmed[0] and repeated[1] >= confirmed[1]
    assert repeated[2:] == confirmed[2:]

    age_contact(tenant, first)
    stale = inventory(tenant, first)
    assert stale["identity_verified"] is True
    assert stale["policy_applied_at"] == confirmed[2]  # Historical evidence, not online state.
    fresh = assign(tenant, first)
    assert fresh["revision"] != ack["revision"]
    assert first.post(path, {"applied_policy": ack}).status_code == 200
    assert inventory(tenant, first)["policy_applied_at"] is None
    assert inventory(tenant, first)["connection"] == "online"
    assert first.post(path, {"applied_policy": fresh}).status_code == 200
    assert snapshot(tenant, first)[3] == 2
    assert inventory(tenant, second)["policy_applied_at"] is None
    assert inventory(other_tenant, foreign)["policy_applied_at"] is None
    with other_tenant.session() as db:
        assert db.get(SensorRegistration, UUID(first.sensor_id)) is None


def test_stale_job_cannot_confirm_policy_for_replacement_session(tenant):
    device = enroll(tenant)
    ack = assign(tenant, device)
    old_job = device.job_id
    old_path = f"{LIVE}/{old_job}/heartbeat"
    assert device.post(old_path, {"applied_policy": ack}).status_code == 200
    assert snapshot(tenant, device)[3] == 1

    # A stale session can recover if no replacement has been started.
    age_contact(tenant, device)
    assert device.post(old_path, {"applied_policy": ack}).status_code == 200
    assert inventory(tenant, device)["connection"] == "online"
    age_contact(tenant, device)
    device.start([])
    assert device.job_id != old_job
    prior = snapshot(tenant, device)
    assert prior[2:] == (None, 1)
    assert inventory(tenant, device)["policy_applied_at"] is None

    # A valid signature/counter for the previous job is NOT proof for the new process.
    result = device.post(old_path, {"applied_policy": ack})
    after = snapshot(tenant, device)
    row = inventory(tenant, device)
    print(
        "AI02 replacement heartbeat:",
        f"http={result.status_code}, last_seen_changed={after[1] != prior[1]},",
        f"policy_applied={row['policy_applied_at'] is not None}, audit_count={after[3]}",
    )
    assert result.status_code == 409
    assert after == prior
    assert row["policy_applied_at"] is None
    with tenant.session() as db:
        assert db.get(IngestionJob, UUID(old_job)).status != "running"
        assert db.get(IngestionJob, UUID(device.job_id)).status == "running"

    current_path = f"{LIVE}/{device.job_id}/heartbeat"
    assert device.post(current_path, {"applied_policy": ack}).status_code == 200
    assert inventory(tenant, device)["policy_applied_at"] is not None
    assert snapshot(tenant, device)[3] == 2


@pytest.mark.parametrize("endpoint", ["heartbeat", "events"])
def test_mix_recheck_after_a_concurrent_job_closure(tenant, other_tenant, endpoint):
    """Inject a committed closure after the initial job read; no real device."""
    device = enroll(tenant)
    foreign = enroll(other_tenant)
    ack = assign(tenant, device)
    before = snapshot(tenant, device)
    foreign_before = snapshot(other_tenant, foreign)
    job_id = UUID(device.job_id)
    with tenant.session() as db:
        old_stats = dict(db.get(IngestionJob, job_id).stats)
    fired = []

    def close_after_read(conn, cursor, statement, *args):
        query = statement.lower()
        if not fired and "from ingestion_jobs" in query and "where ingestion_jobs.id" in query:
            fired.append(True)
            with tenant.session() as db:
                updated = db.execute(
                    update(IngestionJob).where(
                        IngestionJob.id == job_id,
                        IngestionJob.organization_id == tenant.organization_id,
                    ).values(status="completed", completed_at=datetime.now(UTC))
                )
                assert updated.rowcount == 1
                db.commit()

    body = {"applied_policy": ack} if endpoint == "heartbeat" else {"events": [{
        "event_time": datetime.now(UTC).isoformat(),
        "event_type": "lab.synthetic",
        "host_id": "mix-fixture.invalid",
        "severity": "low",
    }]}
    event.listen(engine, "after_cursor_execute", close_after_read)
    try:
        result = device.post(f"{LIVE}/{job_id}/{endpoint}", body)
    finally:
        event.remove(engine, "after_cursor_execute", close_after_read)
    assert fired == [True]
    assert result.status_code == 409, result.text
    assert result.json()["error"]["code"] == "capture_not_running"
    assert snapshot(tenant, device) == before
    assert snapshot(other_tenant, foreign) == foreign_before
    with tenant.session() as db:
        job = db.get(IngestionJob, job_id)
        assert job.status == "completed" and job.stats == old_stats
        assert db.scalar(select(func.count()).select_from(SecurityEvent).where(
            SecurityEvent.ingestion_job_id == job_id,
        )) == 0

    device.start([])
    assert UUID(device.job_id) != job_id
    current = device.post(f"{LIVE}/{device.job_id}/heartbeat", {"applied_policy": ack})
    assert current.status_code == 200
    assert inventory(tenant, device)["policy_applied_at"] is not None
    assert snapshot(other_tenant, foreign) == foreign_before
