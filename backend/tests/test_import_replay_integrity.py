"""Synthetic retained upload/replay integrity, using the migrated PostgreSQL API fixture."""

import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from app.core.bootstrap import seed_rules
from app.core.config import settings
from app.detection import run as detection_run
from app.ingestion import service
from app.main import app
from app.models import Detection, DetectionEvidence, IngestionJob, SecurityEvent
from fastapi.testclient import TestClient
from sqlalchemy import select, text

BASE = "/api/v1/ingest"


def _records(adapter):
    now = datetime.now(UTC).isoformat()
    if adapter == "generic_json":
        good = {"event_time": now, "event_type": "net.conn", "dedup_key": "fixture-a"}
        keyless = {**good, "dedup_key": None}
        return [good, keyless, good, {"event_type": "net.conn"}], 1, 4
    if adapter == "zeek_json":
        good = {"ts": now, "uid": "fixture-z", "id.orig_h": "192.0.2.1"}
        keyless = {**good, "uid": None}
        return [good, keyless, good, {"uid": "invalid"}], 1, 4
    if adapter == "suricata_eve":
        good = {"timestamp": now, "event_type": "flow", "src_ip": "192.0.2.1"}
        keyless = {**good, "src_ip": "192.0.2.2"}
        return [good, keyless, {"event_type": "flow"}], 0, 3
    good = {
        "eventTime": now,
        "eventSource": "fixture.example.test",
        "eventName": "ReadFixture",
        "eventID": "fixture-cloud",
    }
    keyless = {**good, "eventID": None}
    return [good, keyless, good, {"eventTime": now}], 1, 4


def _upload(client, headers, adapter, records):
    payload = records if isinstance(records, bytes) else json.dumps(records).encode()
    return client.post(
        f"{BASE}/upload",
        headers=headers,
        data={"adapter": adapter},
        files={"file": ("synthetic.json", payload, "application/json")},
    )


def _job(tenant, job_id):
    response = tenant.client.get(
        f"{BASE}/jobs/{job_id}", headers=tenant.headers["administrator"]
    )
    assert response.status_code == 200, response.text
    return response.json()


def _replay(tenant, job_id):
    return tenant.client.post(
        f"{BASE}/dead-letter/{job_id}/replay",
        headers=tenant.headers["administrator"],
    )


def _event_ids(tenant, job_id):
    with tenant.session() as db:
        rows = db.scalars(
            select(SecurityEvent).where(SecurityEvent.ingestion_job_id == UUID(job_id))
        ).all()
        return {event.id: event.dedup_key for event in rows}


def _assert_counts(job, accepted, duplicates, quarantined):
    assert {
        key: job["stats"][key] for key in ("accepted", "duplicates", "quarantined")
    } == {"accepted": accepted, "duplicates": duplicates, "quarantined": quarantined}


@pytest.mark.parametrize(
    "adapter", ["generic_json", "zeek_json", "suricata_eve", "aws_cloudtrail"]
)
def test_detector_failure_replay_retains_job_events_and_counts(
    tenant, other_tenant, tmp_path, monkeypatch, adapter,
):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    records, duplicates, invalid_row = _records(adapter)
    actual = service.run_detection_for_job
    calls = []

    def flaky(db, job_id, **kwargs):
        calls.append(job_id)
        if len(calls) <= 2:
            raise RuntimeError("Synthetic transient detector failure")
        return actual(db, job_id, **kwargs)

    monkeypatch.setattr(service, "run_detection_for_job", flaky)
    admin = tenant.headers["administrator"]
    upload = _upload(tenant.client, admin, adapter, records)
    assert upload.status_code == 202, upload.text
    job_id = upload.json()["id"]
    failed = _job(tenant, job_id)
    assert failed["status"] == "failed" and failed["error"]
    _assert_counts(failed, 2, duplicates, 1)
    original = _event_ids(tenant, job_id)
    assert len(original) == 2
    quarantine = tenant.client.get(f"{BASE}/jobs/{job_id}/quarantine", headers=admin).json()
    assert quarantine["job_id"] == job_id
    assert quarantine["items"][0]["row"] == invalid_row
    assert quarantine["items"][0]["error"]

    if adapter == "generic_json":
        # Compatibility: a detector-failed job stored by the pre-fix worker
        # has accepted rows and counters, but no normalization marker.
        with tenant.session() as db:
            job = db.get(IngestionJob, UUID(job_id))
            job.stats = {
                key: value for key, value in job.stats.items()
                if key != "normalization_completed"
            }
            db.commit()

    foreign = other_tenant.client.post(
        f"{BASE}/dead-letter/{job_id}/replay",
        headers=other_tenant.headers["administrator"],
    )
    assert foreign.status_code == 404
    assert _event_ids(other_tenant, job_id) == {}

    second_failure = _replay(tenant, job_id)
    assert second_failure.status_code == 202, second_failure.text
    assert second_failure.json()["id"] == job_id
    assert _job(tenant, job_id)["status"] == "failed"
    # A replay of the same retained job is not a new import, even without a dedup key.
    assert _event_ids(tenant, job_id) == original
    _assert_counts(_job(tenant, job_id), 2, duplicates, 1)

    success = _replay(tenant, job_id)
    assert success.status_code == 202, success.text
    completed = _job(tenant, job_id)
    assert completed["id"] == job_id and completed["status"] == "completed"
    assert completed["error"] is None
    _assert_counts(completed, 2, duplicates, 1)
    assert _event_ids(tenant, job_id) == original
    assert len(calls) == 3 and len(set(calls)) == 1
    assert tenant.client.get(
        f"{BASE}/jobs/{job_id}/quarantine", headers=admin
    ).json() == quarantine
    assert _replay(tenant, job_id).status_code == 409


def test_detector_sql_failure_preserves_accepted_events_and_failed_status(
    tenant, tmp_path, monkeypatch,
):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    records, duplicates, _ = _records("generic_json")
    actual = service.run_detection_for_job

    def sql_failure(db, _job_id, **_kwargs):
        # Actual PostgreSQL statement failure, restricted to the fixture transaction.
        db.execute(text("SELECT 1 / 0"))

    monkeypatch.setattr(service, "run_detection_for_job", sql_failure)
    with TestClient(app, raise_server_exceptions=False) as client:
        uploaded = _upload(client, tenant.headers["administrator"], "generic_json", records)
    assert uploaded.status_code == 202, uploaded.text
    job_id = uploaded.json()["id"]
    failed = _job(tenant, job_id)
    assert failed["status"] == "failed" and "Detection processing failed" in failed["error"]
    _assert_counts(failed, 2, duplicates, 1)
    original = _event_ids(tenant, job_id)
    assert len(original) == 2
    monkeypatch.setattr(service, "run_detection_for_job", actual)
    assert _replay(tenant, job_id).status_code == 202
    assert _job(tenant, job_id)["status"] == "completed"
    assert _event_ids(tenant, job_id) == original
    _assert_counts(_job(tenant, job_id), 2, duplicates, 1)


def test_failed_detection_does_not_commit_partial_findings(tenant, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    with tenant.session() as db:
        seed_rules(db)
        db.commit()
    wall_clock = datetime.now(UTC)
    # Use the prior completed five-minute rule bucket, away from its boundary.
    # A fixture straddling an aligned window can legitimately produce no finding.
    now = wall_clock.replace(minute=(wall_clock.minute // 5) * 5, second=0, microsecond=0)
    now -= timedelta(seconds=30)
    rows = [
        {
            "event_time": (now - timedelta(seconds=i)).isoformat(),
            "event_type": "auth.failure",
            "src_ip": "192.0.2.50",
            "host_id": "synthetic-host.example.test",
            "dedup_key": None if i == 0 else f"auth-fixture-{i}",
        }
        for i in range(10)
    ]
    actual = service.run_detection_for_job
    shadow_batches = []
    partial_findings = []

    def capture_shadow(batch, _tenant):
        shadow_batches.append({row["id"] for row in batch})
        return {"status": "synthetic"}, None

    monkeypatch.setattr(settings, "ml_scoring_enabled", False)
    monkeypatch.setattr(detection_run, "shadow", capture_shadow)

    def after_partial_finding(db, job_id, **kwargs):
        assert actual(db, job_id, **kwargs) >= 1
        db.flush()
        finding = db.scalars(select(Detection).where(Detection.rule_id == "auth_bruteforce")).one()
        partial_findings.append(finding.id)
        raise RuntimeError("Synthetic failure after rule evaluation")

    monkeypatch.setattr(service, "run_detection_for_job", after_partial_finding)
    uploaded = _upload(tenant.client, tenant.headers["administrator"], "generic_json", rows)
    assert uploaded.status_code == 202
    job_id = uploaded.json()["id"]
    assert _job(tenant, job_id)["status"] == "failed"
    assert len(partial_findings) == 1  # The injected failure ran after the intended finding.
    original = _event_ids(tenant, job_id)
    assert len(original) == 10
    with tenant.session() as db:
        assert db.scalars(select(Detection)).all() == []
        assert db.scalars(select(DetectionEvidence)).all() == []
    monkeypatch.setattr(service, "run_detection_for_job", actual)
    assert _replay(tenant, job_id).status_code == 202
    completed = _job(tenant, job_id)
    assert completed["status"] == "completed"
    _assert_counts(completed, 10, 0, 0)
    assert _event_ids(tenant, job_id) == original
    assert shadow_batches == [set(original), set(original)]
    with tenant.session() as db:
        finding = db.scalars(select(Detection).where(Detection.rule_id == "auth_bruteforce")).one()
        linked = set(db.scalars(
            select(DetectionEvidence.event_id).where(DetectionEvidence.detection_id == finding.id)
        ))
        assert linked == set(original)


def test_replay_refuses_mismatched_committed_counter(tenant, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    records, _, _ = _records("generic_json")

    def fail(*_args, **_kwargs):
        raise RuntimeError("Synthetic transient detector failure")

    actual = service.run_detection_for_job
    monkeypatch.setattr(service, "run_detection_for_job", fail)
    uploaded = _upload(tenant.client, tenant.headers["administrator"], "generic_json", records)
    assert uploaded.status_code == 202
    job_id = uploaded.json()["id"]
    original = _event_ids(tenant, job_id)
    assert len(original) == 2
    with tenant.session() as db:
        job = db.get(IngestionJob, UUID(job_id))
        # A synthetic inconsistency: never delete stored evidence to repair the count.
        job.stats = {**job.stats, "accepted": 3}
        db.commit()
    monkeypatch.setattr(service, "run_detection_for_job", actual)
    assert _replay(tenant, job_id).status_code == 202
    failed = _job(tenant, job_id)
    assert failed["status"] == "failed" and failed["error"]
    assert _event_ids(tenant, job_id) == original


def test_unknown_persisted_adapter_does_not_fall_back_to_generic(tenant, tmp_path):
    path = tmp_path / "synthetic.json"
    path.write_text(json.dumps([
        {"event_time": datetime.now(UTC).isoformat(), "event_type": "net.conn"},
    ]), encoding="utf-8")
    with tenant.session() as db:
        job = IngestionJob(
            original_filename=path.name,
            stored_path=str(path),
            adapter="unknown-fixture",
            status="queued",
        )
        db.add(job)
        db.commit()
        job_id = str(job.id)
    service.process_ingestion_job(job_id, tenant.organization_id)
    failed = _job(tenant, job_id)
    assert failed["status"] == "failed" and failed["error"]
    _assert_counts(failed, 0, 0, 0)
    assert _event_ids(tenant, job_id) == {}


@pytest.mark.parametrize(
    ("payload", "status"), [(b"[]", "completed"), (b'[{"bad":', "failed")]
)
def test_empty_array_and_malformed_file_have_distinct_status(
    tenant, tmp_path, monkeypatch, payload, status,
):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    uploaded = _upload(tenant.client, tenant.headers["administrator"], "generic_json", payload)
    assert uploaded.status_code == 202
    job_id = uploaded.json()["id"]
    job = _job(tenant, job_id)
    assert job["status"] == status
    _assert_counts(job, 0, 0, 0)
    assert bool(job["error"]) == (status == "failed")
    assert _event_ids(tenant, job_id) == {}


def test_zero_accept_retry_retains_duplicate_and_full_quarantine_count(
    tenant, tmp_path, monkeypatch,
):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    first = {"event_time": datetime.now(UTC).isoformat(), "event_type": "net.conn",
             "dedup_key": "already-accepted"}
    admin = tenant.headers["administrator"]
    uploaded = _upload(tenant.client, admin, "generic_json", [first])
    assert uploaded.status_code == 202
    assert _job(tenant, uploaded.json()["id"])["status"] == "completed"
    actual = service.run_detection_for_job

    def fail(*_args, **_kwargs):
        raise RuntimeError("Synthetic transient detector failure")

    monkeypatch.setattr(service, "run_detection_for_job", fail)
    uploaded = _upload(
        tenant.client, admin, "generic_json", [first] + [{"event_type": "net.conn"}] * 55,
    )
    assert uploaded.status_code == 202
    job_id = uploaded.json()["id"]
    failed = _job(tenant, job_id)
    assert failed["status"] == "failed"
    _assert_counts(failed, 0, 1, 55)
    samples = failed["stats"]["quarantine_samples"]
    assert len(samples) == 50

    def must_not_reload(*_args, **_kwargs):
        raise AssertionError("A committed normalization phase must not be repeated")

    monkeypatch.setattr(service, "run_detection_for_job", actual)
    monkeypatch.setattr(service, "load_records", must_not_reload)
    assert _replay(tenant, job_id).status_code == 202
    completed = _job(tenant, job_id)
    assert completed["status"] == "completed"
    _assert_counts(completed, 0, 1, 55)
    assert completed["stats"]["quarantine_samples"] == samples
    assert _event_ids(tenant, job_id) == {}
