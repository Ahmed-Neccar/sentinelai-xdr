"""Two-tenant signed acceptance for the connection/start-fence distinction."""
from datetime import UTC, datetime, timedelta
from uuid import UUID

from app.api.v1 import cases, ingest
from app.models import DataSource, IngestionJob, SensorRegistration
from tests.test_response_workflow_api import ALL_CAPABILITIES
from tests.test_sensor_contact_thresholds_pg import (
    AGES,
    LIVE,
    NOW,
    REGISTRY,
    _action_eligible,
    _age,
    _enroll,
    _inventory,
    _sessions,
)


def _payload(sensor):
    return {
        "source_name": f"LAB-PC-{sensor.sensor_id[:8]}",
        "sensor_id": sensor.sensor_id,
        "sensor_public_key": sensor.public_key,
        "host_name": "LAB-PC",
        "sensor_version": "test",
        "capabilities": ALL_CAPABILITIES,
    }


def _snapshot(owner, sensor):
    with owner.session() as db:
        registration = db.get(SensorRegistration, UUID(sensor.sensor_id))
        job = db.get(IngestionJob, UUID(sensor.job_id))
        source = db.get(DataSource, registration.data_source_id)
        return (
            registration.last_request_counter, registration.last_seen_at,
            job.status, job.last_heartbeat_at, source.config.get("policy_applied_at"),
        )


def _error(response, code):
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == code
    return response.json()["error"]["message"]


def test_future_receipts_distinguish_health_from_start_fence_pg(tenant, other_tenant, monkeypatch):
    clock = [NOW - timedelta(minutes=2)]

    class FixedDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock[0].astimezone(tz) if tz else clock[0].replace(tzinfo=None)

    monkeypatch.setattr(ingest, "datetime", FixedDateTime)
    monkeypatch.setattr(cases, "datetime", FixedDateTime)
    enrolled = [_enroll(owner) for owner in (tenant, other_tenant)]
    observed, expected = [], []
    for index, owner in enumerate((tenant, other_tenant)):
        sensor, case_id = enrolled[index]
        foreign, _ = enrolled[1 - index]
        clock[0] = NOW - timedelta(minutes=2)
        policy = {"batch_size": 5, "flush_seconds": 3}
        assigned = owner.client.put(
            f"{REGISTRY}/{sensor.sensor_id}/policy",
            headers=owner.headers["administrator"], json=policy,
        )
        assert assigned.status_code == 200
        ack = {**policy, "revision": _inventory(owner, sensor)["policy_revision"]}
        hb = sensor.post(f"{LIVE}/{sensor.job_id}/heartbeat", {"applied_policy": ack})
        assert hb.status_code == 200
        confirmed = _inventory(owner, sensor)["policy_applied_at"]
        assert confirmed

        clock[0] = NOW
        for age in AGES:
            _age(owner, sensor, age)
            row = _inventory(owner, sensor)
            sessions = _sessions(owner)
            assert set(sessions) == {sensor.job_id}
            session = sessions[sensor.job_id]
            current = age is not None and 0 <= age <= 30
            eligible = age is not None and 0 <= age <= 45
            blocked = age is not None and age <= 30
            assert row["connection"] == (
                "online" if current else "never_seen" if age is None else "offline"
            )
            assert session["state"] == ("online" if current else "stale")
            assert _action_eligible(owner, case_id, sensor) is eligible
            assert row["policy_applied_at"] == confirmed
            message_honest = None
            if blocked:
                before = _snapshot(owner, sensor)
                response = sensor.post(f"{LIVE}/start", _payload(sensor))
                message = _error(response, "sensor_session_already_running")
                message_honest = "ahead of server time" in message and "running session" in message
                assert _snapshot(owner, sensor) == before
                assert set(_sessions(owner)) == {sensor.job_id}
            observed.append((index, age, session.get("start_blocked"), message_honest))
            expected.append((index, age, blocked, True if blocked else None))

        # The start fence is not an identity or permission substitute.
        _age(owner, sensor, -60)
        before = _snapshot(owner, sensor)
        _error(sensor.post(f"{LIVE}/start", {
            **_payload(sensor), "sensor_public_key": foreign.public_key,
        }), "sensor_key_mismatch")
        _error(sensor.post(f"{LIVE}/start", {
            **_payload(sensor), "sensor_id": foreign.sensor_id,
        }), "sensor_credential_bound")
        counter = sensor.counter
        sensor.counter = before[0] - 1
        _error(sensor.post(f"{LIVE}/start", _payload(sensor)), "sensor_request_replayed")
        sensor.counter = counter
        assert owner.client.post(
            f"{LIVE}/start", headers=owner.headers["auditor"], json=_payload(sensor)
        ).status_code == 403
        assert foreign.post(f"{LIVE}/{sensor.job_id}/heartbeat", {}).status_code == 404
        with (other_tenant if index == 0 else tenant).session() as db:
            assert db.get(SensorRegistration, UUID(sensor.sensor_id)) is None
        assert _snapshot(owner, sensor) == before

        # The existing signed session can recover its server receipt without a new job.
        assert sensor.post(f"{LIVE}/{sensor.job_id}/heartbeat", {}).status_code == 200
        assert _inventory(owner, sensor)["connection"] == "online"
        assert _inventory(owner, sensor)["policy_applied_at"] == confirmed
        _age(owner, sensor, -1)
        old_job = sensor.job_id
        assert sensor.post(f"{LIVE}/{old_job}/finish", {}).status_code == 200
        stopped = _sessions(owner)[old_job]
        assert stopped["state"] == "stopped"
        observed.append((index, "stopped", stopped.get("start_blocked"), None))
        expected.append((index, "stopped", False, None))
        sensor.start(ALL_CAPABILITIES)
        assert sensor.job_id != old_job
        assert _inventory(owner, sensor)["policy_applied_at"] is None
        assert sensor.post(f"{LIVE}/{old_job}/heartbeat", {
            "applied_policy": ack,
        }).status_code == 409
        assert _inventory(owner, sensor)["policy_applied_at"] is None
        assert sensor.post(f"{LIVE}/{sensor.job_id}/heartbeat", {
            "applied_policy": ack,
        }).status_code == 200
        assert _inventory(owner, sensor)["policy_applied_at"]
    print("AI02 receipt start fence (tenant, age, hint, honest 409):", observed)
    assert observed == expected
