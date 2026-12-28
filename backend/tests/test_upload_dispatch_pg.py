"""CR-03: durable acceptance across an injected publish failure (disposable PG)."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Barrier
from uuid import UUID

import pytest
from app.api.v1 import ingest
from app.core.config import settings
from app.ingestion import service
from app.main import app
from app.models import AuditLog, IngestionJob, SecurityEvent
from app.workers import upload_dispatch as dispatch
from fastapi.testclient import TestClient
from sqlalchemy import select

BASE = "/api/v1/ingest"
KEY = "cr03-first-job"


def _payload():
    event = {
        "event_time": "2026-12-28T00:00:00Z",
        "event_type": "net.conn",
        "dedup_key": "cr03-key",
    }
    return json.dumps([event, event, {"event_type": "net.conn"}]).encode()


def _upload(client, owner, payload, key=KEY, name="upload.json"):
    return client.post(
        f"{BASE}/upload",
        headers={**owner.headers["analyst"], "Idempotency-Key": key},
        files={"file": (name, payload, "application/json")},
    )


def _snapshot(owner, payload):
    with owner.session() as db:
        jobs = db.scalars(select(IngestionJob)).all()
        audits = db.scalars(select(AuditLog).where(AuditLog.action == "ingest.upload")).all()
        events = db.scalars(select(SecurityEvent)).all()
        assert len(jobs) == len(audits) == 1
        job, audit = jobs[0], audits[0]
        assert job.organization_id == audit.organization_id == owner.organization_id
        assert audit.target_id == str(job.id) and audit.actor_id == job.created_by
        assert job.stored_path and Path(job.stored_path).read_bytes() == payload
        assert job.idempotency_key == KEY
        return job.id, job.status, job.stats, audit.id, [e.id for e in events]


def test_cr03_publish_failure_retains_honest_acceptance(tenant, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    payload = _payload()
    calls = []

    def unavailable(job_id, org_id):
        # A fresh session proves the job and audit committed before publication.
        saved_id, status, stats, _, events = _snapshot(tenant, payload)
        assert (saved_id, status, stats, events) == (job_id, "queued", {}, [])
        calls.append((job_id, org_id))
        raise ConnectionError("Synthetic dispatch outage")

    monkeypatch.setattr(ingest, "enqueue_ingestion", unavailable)
    # Do not let TestClient re-raise the synthetic broker exception; inspect HTTP.
    client = TestClient(app, raise_server_exceptions=False)
    try:
        first = _upload(client, tenant, payload)
        accepted = _snapshot(tenant, payload)
        # A changed request with the same key must neither add nor replace data.
        again = _upload(client, tenant, b"[]", name="different.json")
        assert again.status_code == 202, again.text
        assert UUID(again.json()["id"]) == accepted[0]
        assert _snapshot(tenant, payload) == accepted
        assert accepted[1:] == ("queued", {}, accepted[3], [])
        assert calls == [(accepted[0], tenant.organization_id)]
        assert len(list(tmp_path.iterdir())) == 1
        # An accepted durable job is queued, not completed, despite publish failure.
        assert first.status_code == 202, {
            "first_http": first.status_code,
            "retry_http": again.status_code,
            "job_status": accepted[1],
            "jobs": 1,
            "files": 1,
            "upload_audits": 1,
            "events": len(accepted[4]),
            "publish_attempts": len(calls),
        }
        assert UUID(first.json()["id"]) == accepted[0]
        assert first.json()["status"] == "queued"
    finally:
        client.close()


def _dispatch_state(owner, job_id):
    with owner.session() as db:
        job = db.get(IngestionJob, job_id)
        assert job is not None
        return job.dispatch_attempts, job.dispatch_due_at, job.status, job.error


def _assert_completed(owner, job_id, payload, accepted=1):
    identity, status, stats, audit_id, event_ids = _snapshot(owner, payload)
    assert identity == job_id and status == "completed"
    assert (stats["accepted"], stats["duplicates"], stats["quarantined"]) == (accepted, 1, 1)
    assert len(event_ids) == accepted
    with owner.session() as db:
        assert {e.ingestion_job_id for e in db.scalars(select(SecurityEvent))} == {job_id}
        assert all(e.organization_id == owner.organization_id for e in db.scalars(
            select(SecurityEvent)
        ))
    assert _dispatch_state(owner, job_id)[1:] == (None, "completed", None)
    return audit_id, set(event_ids), stats


def _job_id(response):
    assert response.status_code == 202, response.text
    return UUID(response.json()["id"])


def _fail_publish(*args):
    raise ConnectionError("Synthetic dispatch outage")


def test_cr03_transient_failure_reconciles_without_new_request(tenant, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(service, "run_detection_for_job", lambda *args, **kwargs: 0)
    payload = _payload()
    monkeypatch.setattr(ingest, "enqueue_ingestion", _fail_publish)
    job_id = _job_id(_upload(tenant.client, tenant, payload))
    attempts, due, status, _ = _dispatch_state(tenant, job_id)
    assert attempts == 1 and due is not None and status == "queued"
    before = _snapshot(tenant, payload)
    calls = []

    def deliver(key, org):
        calls.append((key, org))
        service.process_ingestion_job(key, org)

    # A scan before the due time does not republish.
    assert dispatch.reconcile_upload_dispatch(
        tenant.organization_id, send=deliver, now=due - timedelta(microseconds=1)
    )["published"] == 0
    assert calls == []
    assert dispatch.reconcile_upload_dispatch(
        tenant.organization_id, send=deliver, now=due
    )["published"] == 1
    completed = _assert_completed(tenant, job_id, payload)
    assert completed[0] == before[3]
    assert _dispatch_state(tenant, job_id)[0] == 2
    assert calls == [(job_id, tenant.organization_id)]
    assert _job_id(_upload(tenant.client, tenant, b"[]", name="retry.json")) == job_id
    service.process_ingestion_job(job_id, tenant.organization_id)
    assert _assert_completed(tenant, job_id, payload) == completed
    assert len(list(tmp_path.iterdir())) == 1


def test_cr03_commit_gap_and_worker_restart_duplicate_delivery(
    tenant, other_tenant, tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(service, "run_detection_for_job", lambda *args, **kwargs: 0)
    # Commit completed, but the API never reached the first publish/claim.
    monkeypatch.setattr(ingest, "kick_upload_dispatch", lambda *args, **kwargs: None)
    rows = json.loads(_payload())
    rows.insert(2, {**rows[0], "dedup_key": None})
    payload = json.dumps(rows).encode()
    job_id = _job_id(_upload(tenant.client, tenant, payload))
    foreign_id = _job_id(_upload(other_tenant.client, other_tenant, payload))
    before, foreign = _snapshot(tenant, payload), _snapshot(other_tenant, payload)
    attempts, due, status, _ = _dispatch_state(tenant, job_id)
    assert attempts == 0 and due is not None and status == "queued"
    messages = []
    assert dispatch.dispatch_upload(
        job_id, other_tenant.organization_id, send=lambda *args: messages.append(args), now=due
    ) == "skipped"
    assert dispatch.reconcile_upload_dispatch(
        tenant.organization_id, send=lambda *args: messages.append(args), now=due
    )["published"] == 1
    # Broker accepted the message, but the worker is stopped. Keep a recovery marker.
    attempts, due, status, _ = _dispatch_state(tenant, job_id)
    assert attempts == 1 and due is not None and status == "queued"
    assert _snapshot(tenant, payload) == before
    assert _snapshot(other_tenant, payload) == foreign
    assert _dispatch_state(other_tenant, foreign_id)[0] == 0

    # Lease expires before worker restart. An ambiguous/lost delivery is retried.
    assert dispatch.reconcile_upload_dispatch(
        tenant.organization_id, send=lambda *args: messages.append(args), now=due
    )["published"] == 1
    assert messages == [(job_id, tenant.organization_id)] * 2
    service.process_ingestion_job(*messages[0])
    completed = _assert_completed(tenant, job_id, payload, accepted=2)
    service.process_ingestion_job(*messages[1])
    assert _assert_completed(tenant, job_id, payload, accepted=2) == completed
    assert completed[0] == before[3]
    assert _snapshot(other_tenant, payload) == foreign
    assert len(list(tmp_path.iterdir())) == 2


def test_cr03_bounded_failure_and_authorized_manual_replay(tenant, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "job_runner", "inline")
    monkeypatch.setattr(service, "run_detection_for_job", lambda *args, **kwargs: 0)
    real_enqueue = ingest.enqueue_ingestion
    payload = _payload()
    calls = []

    def unavailable(*args):
        calls.append(args)
        _fail_publish(*args)

    monkeypatch.setattr(ingest, "enqueue_ingestion", unavailable)
    job_id = _job_id(_upload(tenant.client, tenant, payload))
    before = _snapshot(tenant, payload)
    for expected in range(1, 4):
        attempts, due, status, _ = _dispatch_state(tenant, job_id)
        assert attempts == expected and due is not None and status == "queued"
        assert dispatch.dispatch_upload(
            job_id, tenant.organization_id, send=unavailable, now=due
        ) == "retry"
        next_due = _dispatch_state(tenant, job_id)[1]
        assert next_due == due + timedelta(seconds=10 * 2**expected)
    attempts, due, status, _ = _dispatch_state(tenant, job_id)
    assert attempts == 4 and due is not None and status == "queued"
    assert dispatch.dispatch_upload(
        job_id, tenant.organization_id, send=unavailable, now=due
    ) == "failed"
    assert dispatch.dispatch_upload(
        job_id, tenant.organization_id, send=unavailable, now=due
    ) == "skipped"
    assert len(calls) == 4
    assert _dispatch_state(tenant, job_id) == (4, None, "failed", dispatch.EXHAUSTED)
    failure = _snapshot(tenant, payload)
    assert failure[0] == before[0] and failure[3:] == before[3:]
    with tenant.session() as db:
        job = db.get(IngestionJob, job_id)
        assert job.completed_at == due
        audit = db.scalars(
            select(AuditLog).where(AuditLog.action == "ingest.dispatch_exhausted")
        ).one()
        assert audit.target_id == str(job_id) and audit.actor_id is None
        assert audit.details == {"attempts": 4}
    retry = _upload(tenant.client, tenant, b"[]", name="retry.json")
    assert _job_id(retry) == job_id and retry.json()["status"] == "failed"
    assert len(calls) == 4
    monkeypatch.setattr(ingest, "enqueue_ingestion", real_enqueue)
    path = f"{BASE}/dead-letter/{job_id}/replay"
    assert tenant.client.post(path, headers=tenant.headers["analyst"]).status_code == 403
    replay = tenant.client.post(path, headers=tenant.headers["administrator"])
    assert _job_id(replay) == job_id
    assert _assert_completed(tenant, job_id, payload)[0] == before[3]
    assert len(list(tmp_path.iterdir())) == 1


def test_cr03_concurrent_claim_and_detector_failure_preserve_keyless_rows(
    tenant, tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "job_runner", "inline")
    monkeypatch.setattr(ingest, "kick_upload_dispatch", lambda *args, **kwargs: None)
    rows = json.loads(_payload())
    rows.insert(2, {**rows[0], "dedup_key": None})
    payload = json.dumps(rows).encode()
    job_id = _job_id(_upload(tenant.client, tenant, payload))
    before = _snapshot(tenant, payload)
    due = _dispatch_state(tenant, job_id)[1]
    assert due is not None
    barrier = Barrier(2, timeout=10)
    messages = []

    def claim():
        barrier.wait()
        return dispatch.dispatch_upload(
            job_id, tenant.organization_id, send=lambda *args: messages.append(args), now=due
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(claim) for _ in range(2)]
        assert sorted(f.result(timeout=15) for f in futures) == ["published", "skipped"]
    assert messages == [(job_id, tenant.organization_id)]

    def broken_detector(*args, **kwargs):
        raise RuntimeError("Synthetic detector failure")

    monkeypatch.setattr(service, "run_detection_for_job", broken_detector)
    service.process_ingestion_job(*messages[0])
    failed = _snapshot(tenant, payload)
    assert failed[0] == job_id and failed[1] == "failed" and failed[3] == before[3]
    assert (failed[2]["accepted"], failed[2]["duplicates"], failed[2]["quarantined"]) == (2, 1, 1)
    assert len(failed[4]) == 2 and failed[2]["normalization_completed"] is True
    assert _dispatch_state(tenant, job_id)[1] is None
    service.process_ingestion_job(*messages[0])
    assert _snapshot(tenant, payload) == failed
    monkeypatch.setattr(service, "run_detection_for_job", lambda *args, **kwargs: 0)
    replay = tenant.client.post(
        f"{BASE}/dead-letter/{job_id}/replay", headers=tenant.headers["administrator"]
    )
    assert _job_id(replay) == job_id
    completed = _assert_completed(tenant, job_id, payload, accepted=2)
    assert completed[0] == before[3] and completed[1] == set(failed[4])
    assert len(list(tmp_path.iterdir())) == 1


def test_cr03_lease_after_claim_crash(tenant, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(ingest, "kick_upload_dispatch", lambda *args, **kwargs: None)
    monkeypatch.setattr(service, "run_detection_for_job", lambda *args, **kwargs: 0)
    payload = _payload()
    job_id = _job_id(_upload(tenant.client, tenant, payload))
    due = _dispatch_state(tenant, job_id)[1]
    assert due is not None

    # Simulate process death after committing the claim, before publish returns.
    class ProcessStopped(BaseException):
        pass

    def crash(*args):
        raise ProcessStopped

    with pytest.raises(ProcessStopped):
        dispatch.dispatch_upload(job_id, tenant.organization_id, send=crash, now=due)
    attempts, lease, state, _ = _dispatch_state(tenant, job_id)
    assert attempts == 1 and state == "queued" and lease == due + timedelta(seconds=60)
    assert dispatch.dispatch_upload(
        job_id, tenant.organization_id, send=service.process_ingestion_job, now=lease
    ) == "published"
    _assert_completed(tenant, job_id, payload)
    assert _dispatch_state(tenant, job_id)[0] == 2


def test_cr03_beat_registration_and_task_delegate(monkeypatch):
    from app.workers import tasks
    from app.workers.celery_app import celery_app

    scheduled = celery_app.conf.beat_schedule["reconcile-accepted-uploads"]
    assert scheduled["task"] == tasks.reconcile_upload_dispatch_task.name
    assert scheduled["schedule"] == dispatch.SWEEP_SECONDS
    results = {"published": 1, "retry": 0, "failed": 0, "skipped": 0, "errors": 0}
    calls = []

    def scan():
        calls.append("scan")
        return results

    monkeypatch.setattr(dispatch, "reconcile_upload_dispatch", scan)
    assert tasks.reconcile_upload_dispatch_task.run() == results
    assert calls == ["scan"]
