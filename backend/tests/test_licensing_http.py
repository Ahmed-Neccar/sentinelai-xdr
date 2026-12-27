"""Offline signatures, seat enforcement and preserved historical read access."""

import base64
import json
from datetime import UTC, datetime

from app.core import licensing
from app.core.config import settings
from app.models import AuditLog
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from tests.test_response_workflow_api import Sensor, _role


def test_signed_lifecycle(tenant, other_tenant, tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "SENTINEL_LICENSE_PUBLIC_KEY",
        base64.b64encode(key.public_key().public_bytes_raw()).decode(),
    )
    epoch = int(datetime.now(UTC).timestamp())
    clock = [epoch]
    monkeypatch.setattr(licensing, "_now", lambda: clock[0])
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    uri, registry = "/api/v1/commercial/license", "/api/v1/ingest/live/sensors"
    client, admin = tenant.client, tenant.headers["administrator"]

    def snapshot(owner=tenant, **fields):
        value = {
            "site": str(owner.organization_id),
            "revision": 1,
            "kind": "trial",
            "plan": "Starter",
            "start": epoch - 1,
            "end": epoch + 20,
            "seats": 1,
            "grace": 0,
            **fields,
        }
        if value["kind"] == "revoke":
            value = {k: v for k, v in value.items() if k in {"site", "kind", "revision"}}
        body = json.dumps(value, separators=(",", ":"))
        return {"body": body, "signature": base64.b64encode(key.sign(body.encode())).decode()}

    def apply(**fields):
        return client.post(uri, headers=admin, json=snapshot(**fields))

    def status():
        return client.get(uri, headers=admin).json()

    def upload():
        return client.post(
            "/api/v1/ingest/upload",
            headers=admin,
            files={
                "file": (
                    "sample.json",
                    json.dumps(
                        [
                            {
                                "event_time": datetime.now(UTC).isoformat(),
                                "event_type": "net.conn",
                                "dedup_key": "license-test",
                            }
                        ]
                    ),
                    "application/json",
                )
            },
        )

    assert status()["phase"] == "inactive"
    assert upload().status_code == 403
    assert client.get(uri, headers=tenant.headers["analyst"]).status_code == 403
    foreign = client.post(uri, headers=admin, json=snapshot(other_tenant))
    assert foreign.status_code == 422
    tampered = snapshot()
    tampered["body"] += " "
    assert client.post(uri, headers=admin, json=tampered).status_code == 422
    assert apply(seats=51).status_code == 422
    assert apply().json()["phase"] == "trial"
    assert apply().status_code == 409

    with tenant.session() as db:
        _role(db, "ingestion_service")
        db.commit()

    def sensor():
        identity = client.post(registry + "/enrollment", headers=admin, json={"name": "Lab"}).json()
        return Sensor(client, tenant.slug, identity["email"], identity["password"])

    first, second = sensor(), sensor()
    first.start([])
    assert status()["devices"] == 1
    denied = second.post(
        "/api/v1/ingest/live/start",
        {
            "source_name": "second",
            "sensor_id": second.sensor_id,
            "sensor_public_key": second.public_key,
            "host_name": "LAB-SECOND",
            "sensor_version": "test",
            "capabilities": [],
        },
    )
    assert denied.status_code == 403 and denied.json()["error"]["code"] == "license_required"
    assert status()["devices"] == 1
    assert upload().status_code == 202
    assert client.get("/api/v1/events", headers=admin).json()["total"] == 1

    clock[0] = epoch + 21
    assert status()["phase"] == "expired"
    assert not status()["write"] and status()["read"]
    assert upload().status_code == 403
    assert client.get("/api/v1/events", headers=admin).json()["total"] == 1
    assert apply(revision=2, end=epoch + 60).status_code == 409

    upgraded = apply(
        revision=2, kind="paid", plan="Professional", seats=2, end=epoch + 60, grace=30
    ).json()
    assert upgraded["write"] and upgraded["plan"] == "Professional"
    second.start([])
    assert status()["devices"] == 2
    downgraded = apply(
        revision=3, kind="paid", plan="Starter", seats=1, end=epoch + 60, grace=30
    ).json()
    assert downgraded["plan"] == "Starter" and not downgraded["write"] and downgraded["read"]
    assert upload().status_code == 403
    assert client.get("/api/v1/events", headers=admin).json()["total"] == 1
    # Capacity is restored only by a newer signed snapshot, not by reinstalling
    # a previously accepted license.
    assert apply(revision=2, kind="paid", seats=2, end=epoch + 60).status_code == 409
    assert apply(revision=4, kind="paid", seats=2, end=epoch + 60, grace=30).json()["write"]
    clock[0] = epoch + 60
    assert status()["phase"] == "grace" and status()["write"]
    clock[0] = epoch + 90
    assert status()["phase"] == "expired"
    clock[0] = epoch + 80
    assert status()["phase"] == "clock_rollback"
    clock[0] = epoch + 91
    assert apply(revision=5, kind="revoke").json()["phase"] == "revoked"
    assert apply(revision=2, kind="paid", end=epoch + 120).status_code == 409
    assert (
        other_tenant.client.get(uri, headers=other_tenant.headers["administrator"]).json()["phase"]
        == "inactive"
    )
    with tenant.session() as db:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.action == "commercial.license_applied")
        ).all()
        assert {row.details["revision"] for row in rows} == {1, 2, 3, 4, 5}
    previous = key
    monkeypatch.setenv("SENTINEL_LICENSE_PREVIOUS_PUBLIC_KEY",
                       base64.b64encode(previous.public_key().public_bytes_raw()).decode())
    new_key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("SENTINEL_LICENSE_PUBLIC_KEY",
                       base64.b64encode(new_key.public_key().public_bytes_raw()).decode())
    assert status()["phase"] == "revoked"
    assert apply(revision=6, kind="revoke").status_code == 422
    key = new_key
    assert apply(revision=6, kind="revoke").status_code == 200
