"""Normal sensor enrollment capacity, using the migrated disposable PG fixture in CI."""

import base64
import json
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID, uuid4

from app.models import SensorRegistration, User
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from tests.test_response_workflow_api import Sensor, _role

REGISTRY = "/api/v1/ingest/live/sensors"
LICENSE = "/api/v1/commercial/license"
START = "/api/v1/ingest/live/start"


def test_two_seat_concurrent_enrollment_and_rotation_pg(tenant, monkeypatch):
    # The tenant fixture skips unless its migrated test database is configured.
    # Everything below is synthetic data through the in-process ASGI TestClient.
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "SENTINEL_LICENSE_PUBLIC_KEY",
        base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii"),
    )
    now = int(time.time())
    body = json.dumps(
        {
            "site": str(tenant.organization_id),
            "revision": 1,
            "kind": "trial",
            "plan": "Starter",
            "start": now - 1,
            "end": now + 600,
            "seats": 2,
            "grace": 0,
        },
        separators=(",", ":"),
    )
    admin, client = tenant.headers["administrator"], tenant.client
    activation = client.post(
        LICENSE,
        headers=admin,
        json={"body": body, "signature": base64.b64encode(key.sign(body.encode())).decode()},
    )
    assert activation.status_code == 200

    with tenant.session() as db:
        _role(db, "ingestion_service")
        db.commit()

    def enroll():
        response = client.post(REGISTRY + "/enrollment", headers=admin, json={"name": "Lab"})
        assert response.status_code == 201
        account = response.json()
        return Sensor(client, tenant.slug, account["email"], account["password"])

    def start(sensor):
        return sensor.post(
            START,
            {
                "source_name": f"Lab-{sensor.sensor_id[:8]}",
                "sensor_id": sensor.sensor_id,
                "sensor_public_key": sensor.public_key,
                "host_name": "LAB",
                "sensor_version": "test",
                "capabilities": [],
            },
        )

    def device_count():
        response = client.get(LICENSE, headers=admin)
        assert response.status_code == 200
        return response.json()["devices"]

    def registration_state(sensor):
        with tenant.session() as db:
            row = db.get(SensorRegistration, UUID(sensor.sensor_id))
            assert row is not None
            user = db.get(User, row.credential_user_id)
            assert user is not None
            return row.status, user.is_active, user.token_version

    first, second, third, fourth = (enroll() for _ in range(4))
    assert start(first).status_code == 201
    assert device_count() == 1

    barrier = Barrier(2, timeout=15)

    def submit(sensor):
        barrier.wait()
        return start(sensor)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(submit, sensor) for sensor in (second, third)]
        results = [future.result(timeout=30) for future in futures]
    assert sorted(response.status_code for response in results) == [201, 403]
    refused = next(response for response in results if response.status_code == 403)
    assert refused.json()["error"]["code"] == "license_required"
    assert device_count() == 2
    with tenant.session() as db:
        active = db.scalars(
            select(SensorRegistration).where(
                SensorRegistration.organization_id == tenant.organization_id,
                SensorRegistration.status == "active",
            )
        ).all()
        assert len(active) == 2

    def rotate(sensor):
        return client.post(
            f"{REGISTRY}/{sensor.sensor_id}/rotate-credential",
            headers=admin,
            json={"password": f"Synthetic-{uuid4()}"},
        )

    def revoke(sensor):
        response = client.post(f"{REGISTRY}/{sensor.sensor_id}/revoke", headers=admin)
        assert response.status_code == 200

    # Rotating an already active registration does not consume another seat.
    assert rotate(first).status_code == 200
    assert device_count() == 2
    revoke(first)
    assert device_count() == 1
    assert start(fourth).status_code == 201
    assert device_count() == 2
    before = registration_state(first)
    assert before[:2] == ("revoked", False)

    # Reactivation at capacity must leave the revoked registration unchanged.
    denied = rotate(first)
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "license_required"
    assert registration_state(first) == before
    assert device_count() == 2

    # With a freed seat, the same legitimate operation can succeed.
    revoke(fourth)
    assert device_count() == 1
    assert rotate(first).status_code == 200
    assert registration_state(first) == ("active", True, before[2] + 1)
    assert device_count() == 2
