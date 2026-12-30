"""Source-management regressions using only synthetic, tenant-scoped PostgreSQL fixtures."""

import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from app.core.bootstrap import seed_rules
from app.core.config import settings
from app.main import app
from app.models import (
    DataSource,
    Detection,
    DetectionEvidence,
    IngestionJob,
    SecurityEvent,
    SensorRegistration,
)
from fastapi.testclient import TestClient
from sqlalchemy import select

SOURCES = "/api/v1/data-sources"


def _create(tenant, name, **fields):
    response = tenant.client.post(
        SOURCES,
        headers=tenant.headers["administrator"],
        json={"name": name, "source_type": "file", **fields},
    )
    assert response.status_code == 201, response.text
    return response.json()


@pytest.mark.parametrize("field", ["name", "source_type"])
def test_source_rejects_whitespace(tenant, field):
    payload = {"name": "valid", "source_type": "file", field: " \t\n "}
    admin = tenant.headers["administrator"]
    assert tenant.client.post(SOURCES, headers=admin, json=payload).status_code == 422
    source = _create(tenant, "original")
    path = f"{SOURCES}/{source['id']}"
    assert tenant.client.patch(path, headers=admin, json=payload).status_code == 422
    assert tenant.client.get(path, headers=admin).json() == source


@pytest.mark.parametrize("operation", ["create", "rename"])
def test_same_tenant_duplicate_returns_conflict(tenant, other_tenant, operation):
    original = _create(tenant, "shared-name", config={"marker": "owner"})
    other = _create(other_tenant, "shared-name", config={"marker": "other"})
    assert original["id"] != other["id"]
    rename_target = _create(tenant, "rename-target", config={"marker": "unchanged"})
    admin = tenant.headers["administrator"]
    payload = {"name": "shared-name", "source_type": "file", "config": {"marker": "new"}}
    # Observe HTTP errors rather than letting TestClient re-raise a server exception.
    with TestClient(app, raise_server_exceptions=False) as client:
        if operation == "create":
            response = client.post(SOURCES, headers=admin, json=payload)
        else:
            response = client.patch(
                f"{SOURCES}/{rename_target['id']}", headers=admin, json=payload
            )
    assert response.status_code == 409, response.text
    assert tenant.client.get(f"{SOURCES}/{original['id']}", headers=admin).json() == original
    assert tenant.client.get(
        f"{SOURCES}/{rename_target['id']}", headers=admin
    ).json() == rename_target
    other_admin = other_tenant.headers["administrator"]
    assert other_tenant.client.get(
        f"{SOURCES}/{other['id']}", headers=other_admin
    ).json() == other
    assert tenant.client.get(SOURCES, headers=admin).json()["total"] == 2


def test_source_schema_roles_and_tenant_isolation(tenant, other_tenant):
    source = _create(tenant, "shared", config={"custom": {"labels": ["fixture"]}})
    foreign = _create(other_tenant, "shared")
    path = f"{SOURCES}/{source['id']}"
    payload = {"name": "renamed", "source_type": "file", "config": {"custom": True}}
    client = tenant.client
    admin = tenant.headers["administrator"]
    assert client.get(SOURCES, headers=tenant.headers["analyst"]).json()["items"] == [source]
    assert client.get(SOURCES, headers=tenant.headers["auditor"]).status_code == 403
    assert client.get(SOURCES).status_code == 401
    for role in ("analyst", "auditor"):
        assert client.post(SOURCES, headers=tenant.headers[role], json=payload).status_code == 403
        assert client.patch(path, headers=tenant.headers[role], json=payload).status_code == 403
    for invalid in (
        {"source_type": "file"},
        {"name": "", "source_type": "file"},
        {"name": "name"},
        {**payload, "config": None},
        {**payload, "config": []},
        {**payload, "config": "invalid"},
        {**payload, "name": 12},
    ):
        assert client.post(SOURCES, headers=admin, json=invalid).status_code == 422
        assert client.patch(path, headers=admin, json=invalid).status_code == 422
    foreign_path = f"{SOURCES}/{foreign['id']}"
    assert client.get(foreign_path, headers=admin).status_code == 404
    assert client.patch(foreign_path, headers=admin, json=payload).status_code == 404
    assert client.get(path, headers=admin).json() == source
    renamed = client.patch(
        path, headers=admin, json={"name": "renamed", "source_type": "file"}
    )
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["config"] == source["config"]
    changed = client.patch(path, headers=admin, json=payload)
    assert changed.status_code == 200, changed.text
    assert changed.json()["config"] == payload["config"]
    cleared = client.patch(path, headers=admin, json={**payload, "config": {}})
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["config"] == {}
    other_admin = other_tenant.headers["administrator"]
    assert other_tenant.client.get(SOURCES, headers=other_admin).json()["items"] == [foreign]


def _sensor(tenant):
    from test_response_workflow_api import Sensor, _role

    with tenant.session() as db:
        _role(db, "ingestion_service")
        db.commit()
    account = tenant.client.post(
        "/api/v1/ingest/live/sensors/enrollment",
        headers=tenant.headers["administrator"],
        json={"name": "synthetic-source-test"},
    )
    assert account.status_code == 201, account.text
    sensor = Sensor(tenant.client, tenant.slug, account.json()["email"], account.json()["password"])
    sensor.start(["network.headers"])
    admin = tenant.headers["administrator"]
    job = tenant.client.get(f"/api/v1/ingest/jobs/{sensor.job_id}", headers=admin).json()
    policy = tenant.client.put(
        f"/api/v1/ingest/live/sensors/{sensor.sensor_id}/policy",
        headers=admin,
        json={"batch_size": 20, "flush_seconds": 5},
    )
    assert policy.status_code == 200, policy.text
    assert sensor.post(f"/api/v1/ingest/live/{sensor.job_id}/heartbeat", {}).status_code == 200
    path = f"{SOURCES}/{job['data_source_id']}"
    source = tenant.client.get(path, headers=admin).json()
    return sensor, path, source


def test_registered_source_rename_preserves_identity_and_policy(tenant, other_tenant):
    sensor, path, source = _sensor(tenant)
    client = tenant.client
    admin = tenant.headers["administrator"]
    renamed = client.patch(
        path, headers=admin, json={"name": "sensor-display", "source_type": source["source_type"]}
    )
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["id"] == source["id"]
    assert renamed.json()["config"] == source["config"]
    sensors = client.get("/api/v1/ingest/live/sensors", headers=admin).json()
    assert len(sensors) == 1
    assert sensors[0]["sensor_id"] == sensor.sensor_id
    assert sensors[0]["source_name"] == "sensor-display"
    assert sensors[0]["identity_verified"] is True
    assert sensors[0]["policy_applied_at"] is None
    assert sensors[0]["policy_revision"] == source["config"]["policy_revision"]
    assert sensors[0]["delivery_policy"] == source["config"]["delivery_policy"]
    assert sensors[0]["diagnostics"] == source["config"]["sensor_diagnostics"]
    ack = sensor.post(
        f"/api/v1/ingest/live/{sensor.job_id}/heartbeat",
        {"applied_policy": {
            "revision": sensors[0]["policy_revision"], "batch_size": 20, "flush_seconds": 5,
        }},
    )
    assert ack.status_code == 200, ack.text
    assert client.get("/api/v1/ingest/live/sensors", headers=admin).json()[0]["policy_applied_at"]
    live = sensor.post(
        f"/api/v1/ingest/live/{sensor.job_id}/events",
        {"events": [{
            "event_time": datetime.now(UTC).isoformat(),
            "event_type": "auth.success",
            "host_id": "synthetic-host",
            "dedup_key": str(uuid4()),
        }]},
    )
    assert live.status_code == 202, live.text
    assert live.json()["accepted"] == 1
    assert live.json()["duplicates"] == live.json()["quarantined"] == 0
    event = client.get("/api/v1/events", headers=admin).json()["items"][0]
    assert event["data_source_id"] == source["id"]
    assert event["source_name"] == "sensor-display"
    assert event["ingestion_job_id"] == sensor.job_id
    with tenant.session() as db:
        registration = db.get(SensorRegistration, UUID(sensor.sensor_id))
        assert registration.data_source_id == UUID(source["id"])
        assert db.get(IngestionJob, UUID(sensor.job_id)).data_source_id == UUID(source["id"])
        assert db.get(DataSource, UUID(source["id"])).config["sensor_id"] == sensor.sensor_id
    other_admin = other_tenant.headers["administrator"]
    assert other_tenant.client.get(path, headers=other_admin).status_code == 404
    assert other_tenant.client.get("/api/v1/ingest/live/sensors", headers=other_admin).json() == []


@pytest.mark.parametrize("change", ["config", "clear", "type"])
def test_registered_source_rejects_server_metadata_mutation(tenant, change):
    sensor, path, source = _sensor(tenant)
    admin = tenant.headers["administrator"]
    payload = {"name": source["name"], "source_type": source["source_type"]}
    if change == "config":
        payload["config"] = {
            **source["config"],
            "policy_applied_at": datetime.now(UTC).isoformat(),
            "sensor_id": str(uuid4()),
        }
    elif change == "clear":
        payload["config"] = {}
    else:
        payload["source_type"] = "file"
    result = tenant.client.patch(path, headers=admin, json=payload)
    assert result.status_code == 409, result.text
    assert tenant.client.get(path, headers=admin).json() == source
    same = tenant.client.patch(
        path,
        headers=admin,
        json={
            "name": "rename-with-snapshot", "source_type": source["source_type"],
            "config": source["config"],
        },
    )
    assert same.status_code == 200, same.text
    assert same.json()["config"] == source["config"]
    registered = tenant.client.get("/api/v1/ingest/live/sensors", headers=admin).json()[0]
    assert registered["sensor_id"] == sensor.sensor_id
    assert registered["policy_applied_at"] is None


def _source_fixture_clock(phase: int) -> datetime:
    # Simulate a second within a recent, already closed 300-second UTC window.
    start = int(datetime.now(UTC).timestamp() // 300) * 300 - 300
    return datetime.fromtimestamp(start + phase, tz=UTC)


def _source_auth_failure_records(anchor: datetime) -> list[dict]:
    return [
        {
            "event_time": (anchor - timedelta(seconds=i)).isoformat(),
            "event_type": "auth.failure",
            "src_ip": "192.0.2.7",
            "host_id": "lab-host.example.test",
            "dedup_key": str(uuid4()),
        }
        for i in range(10)
    ]


@pytest.mark.parametrize("clock_phase", [4, 120], ids=["split-5-5", "within-window"])
def test_source_rename_keeps_upload_job_event_detection_evidence(
    tenant, other_tenant, monkeypatch, tmp_path, clock_phase,
):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    with tenant.session() as db:
        seed_rules(db)
        db.commit()
    source = _create(tenant, "file-original", config={"label": "fixture"})
    foreign = _create(other_tenant, "file-original")
    admin = tenant.headers["administrator"]
    client = tenant.client
    # This is a source-identity/evidence test, not a rule-window boundary test.
    # Keep all ten events in a previous closed UTC bucket at either clock phase.
    clock = _source_fixture_clock(clock_phase)
    window_start = int(clock.timestamp() // 300) * 300 - 300
    records = _source_auth_failure_records(datetime.fromtimestamp(window_start + 30, tz=UTC))

    def upload(source_id):
        return client.post(
            "/api/v1/ingest/upload",
            headers=admin,
            data={"adapter": "generic_json", "data_source_id": source_id},
            files={"file": ("source.json", json.dumps(records), "application/json")},
        )

    assert upload(foreign["id"]).status_code == 400
    result = upload(source["id"])
    assert result.status_code == 202, result.text
    job_id = result.json()["id"]
    job_path = f"/api/v1/ingest/jobs/{job_id}"
    job = client.get(job_path, headers=admin).json()
    assert job["status"] == "completed", job
    assert job["data_source_id"] == source["id"]
    assert job["stats"]["accepted"] == len(records)
    rule = next(
        row for row in job["stats"]["rule_evaluation"] if row["rule_id"] == "auth_bruteforce"
    )
    assert (rule["events"], rule["matches"]) == (10, 1)
    events = client.get("/api/v1/events", headers=admin).json()["items"]
    event_ids = {event["id"] for event in events}
    assert len(event_ids) == len(records)
    with tenant.session() as db:
        detection = db.scalars(
            select(Detection).where(Detection.rule_id == "auth_bruteforce")
        ).one()
        detection_id = str(detection.id)
    detection_path = f"/api/v1/detections/{detection_id}"
    evidence = client.get(detection_path, headers=admin).json()["linked_events"]
    assert evidence and set(evidence) <= event_ids

    renamed = client.patch(
        f"{SOURCES}/{source['id']}", headers=admin,
        json={"name": "file-renamed", "source_type": "file", "config": source["config"]},
    )
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["id"] == source["id"]
    assert client.get(job_path, headers=admin).json()["data_source_id"] == source["id"]
    assert set(client.get(detection_path, headers=admin).json()["linked_events"]) == set(evidence)
    for event_id in event_ids:
        event = client.get(f"/api/v1/events/{event_id}", headers=admin).json()
        assert event["data_source_id"] == source["id"]
        assert event["source_name"] == "file-renamed"
        assert event["ingestion_job_id"] == job_id
    with tenant.session() as db:
        trace = (
            select(SecurityEvent.id, SecurityEvent.data_source_id, SecurityEvent.ingestion_job_id)
            .join(DetectionEvidence, DetectionEvidence.event_id == SecurityEvent.id)
            .where(DetectionEvidence.detection_id == UUID(detection_id))
        )
        assert {tuple(map(str, row)) for row in db.execute(trace)} == {
            (event_id, source["id"], job_id) for event_id in evidence
        }
    other_admin = other_tenant.headers["administrator"]
    assert other_tenant.client.get(job_path, headers=other_admin).status_code == 404
    assert other_tenant.client.get(detection_path, headers=other_admin).status_code == 404
    assert other_tenant.client.get("/api/v1/events", headers=other_admin).json()["total"] == 0


def test_source_auth_failure_split_control(tenant, monkeypatch, tmp_path):
    """The old clock phase accepts all ten rows, but neither fixed bucket meets eight."""
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    with tenant.session() as db:
        seed_rules(db)
        db.commit()
    source = _create(tenant, "boundary-control")
    admin = tenant.headers["administrator"]
    client = tenant.client
    records = _source_auth_failure_records(_source_fixture_clock(4))
    response = client.post(
        "/api/v1/ingest/upload",
        headers=admin,
        data={"adapter": "generic_json", "data_source_id": source["id"]},
        files={"file": ("boundary.json", json.dumps(records), "application/json")},
    )
    assert response.status_code == 202, response.text
    job = client.get(f"/api/v1/ingest/jobs/{response.json()['id']}", headers=admin).json()
    assert job["status"] == "completed", job
    assert job["data_source_id"] == source["id"]
    stats = job["stats"]
    assert (stats["accepted"], stats["duplicates"], stats["quarantined"]) == (10, 0, 0)
    rule = next(row for row in stats["rule_evaluation"] if row["rule_id"] == "auth_bruteforce")
    assert (rule["events"], rule["matches"]) == (10, 0)
    events = client.get("/api/v1/events", headers=admin).json()["items"]
    assert len({event["id"] for event in events}) == 10
    buckets = Counter(
        int(datetime.fromisoformat(event["event_time"]).timestamp()) // 300 for event in events
    )
    assert sorted(buckets.values()) == [5, 5]
    with tenant.session() as db:
        findings = db.scalars(select(Detection).where(Detection.rule_id == "auth_bruteforce")).all()
        assert findings == []
