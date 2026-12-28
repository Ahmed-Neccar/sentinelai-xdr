"""Independent CR-03 dispatch contracts using only disposable PG/ASGI fixtures."""

import hashlib
import json
from datetime import timedelta
from pathlib import Path
from uuid import UUID

from app.api.v1 import ingest
from app.core.config import settings
from app.ingestion import service
from app.models import AuditLog, IngestionJob, SecurityEvent
from app.workers import upload_dispatch as dispatch
from sqlalchemy import select, text

BASE = "/api/v1/ingest"
KEY = "independent-cr03"


def payload(tag):
    first = {"event_time": "2026-02-03T09:00:00Z", "event_type": "auth.success",
             "dedup_key": "shared-fixture-key"}
    second = {"event_time": "2026-02-03T09:01:00Z", "event_type": "net.conn"}
    rows = [first, {**first}, second, {**second, "event_time": "2026-02-03T09:02:00Z"},
            {"event_type": "fixture.invalid"}]
    if tag == "beta":
        rows = [first, second]
    return json.dumps(rows).encode()


def submit(org, data, name="synthetic.json"):
    response = org.client.post(
        BASE + "/upload",
        headers={**org.headers["analyst"], "Idempotency-Key": KEY},
        files={"file": (name, data, "application/json")},
    )
    assert response.status_code == 202
    return UUID(response.json()["id"]), response.json()["status"]


def state(org):
    with org.session() as db:
        job = db.scalars(select(IngestionJob)).one()
        assert job.organization_id == org.organization_id
        assert job.stored_path
        events = db.scalars(select(SecurityEvent)).all()
        assert all(e.organization_id == org.organization_id for e in events)
        assert all(e.ingestion_job_id == job.id for e in events)
        audits = db.scalars(select(AuditLog).where(
            AuditLog.target_id == str(job.id)
        ).order_by(AuditLog.seq)).all()
        assert all(a.organization_id == org.organization_id for a in audits)
        return {
            "id": job.id, "status": job.status, "attempts": job.dispatch_attempts,
            "due": job.dispatch_due_at, "error": job.error, "stats": job.stats,
            "path": job.stored_path, "digest": hashlib.sha256(
                Path(job.stored_path).read_bytes()
            ).hexdigest(),
            "events": sorted((str(e.id), e.event_type, e.dedup_key or "") for e in events),
            "audit": [(a.action, a.id, a.actor_id, a.details) for a in audits],
            "creator": job.created_by,
        }


def receipt(saved, content):
    assert saved["digest"] == hashlib.sha256(content).hexdigest()
    uploads = [a for a in saved["audit"] if a[0] == "ingest.upload"]
    assert len(uploads) == 1 and uploads[0][2] == saved["creator"]
    return saved["id"], saved["path"], saved["digest"], uploads[0][1]


def assert_finished(org, expected, original, count):
    current = state(org)
    assert receipt(current, expected) == original
    assert current["status"] == "completed" and current["due"] is None
    assert current["error"] is None
    assert tuple(current["stats"][key] for key in
                 ("accepted", "duplicates", "quarantined")) == count
    assert len(current["events"]) == count[0]
    keys = [item[2] for item in current["events"]]
    assert keys.count("shared-fixture-key") == 1
    assert keys.count("") == count[0] - 1
    return current


def _fixture(tenant, other_tenant, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "job_runner", "inline")
    monkeypatch.setattr(service, "run_detection_for_job", lambda *args, **kwargs: 0)
    for org in (tenant, other_tenant):
        with org.session() as db:
            assert tuple(db.execute(text(
                "SELECT current_user,rolsuper,rolbypassrls FROM pg_roles "
                "WHERE rolname=current_user"
            )).one()) == ("sentinel_runtime", False, False)


def test_ai05_cr03_stale_producer_ack_cannot_replace_new_claim(
    tenant, other_tenant, tmp_path, monkeypatch
):
    _fixture(tenant, other_tenant, tmp_path, monkeypatch)
    calls = []

    def unavailable(key, org):
        calls.append((key, org))
        raise ConnectionError("synthetic producer exception")

    monkeypatch.setattr(ingest, "enqueue_ingestion", unavailable)
    a, b = payload("alpha"), payload("beta")
    key_a, status_a = submit(tenant, a)
    key_b, status_b = submit(other_tenant, b)
    assert status_a == status_b == "queued" and key_a != key_b
    initial_a, initial_b = state(tenant), state(other_tenant)
    original_a, original_b = receipt(initial_a, a), receipt(initial_b, b)
    assert initial_a["attempts"] == initial_b["attempts"] == 1
    assert initial_a["events"] == initial_b["events"] == []
    assert calls == [(key_a, tenant.organization_id), (key_b, other_tenant.organization_id)]
    assert submit(tenant, b, "ignored.json") == (key_a, "queued")
    assert state(tenant) == initial_a
    due = initial_a["due"]
    assert due is not None
    timeline = []
    inner_calls = []

    def later_failure(key, org):
        inner_calls.append((key, org))
        raise ConnectionError("synthetic later producer failure")

    def slow_ack(key, org):
        # Claim #2 is committed and its sender has not returned yet.
        claimed = state(tenant)
        assert claimed["attempts"] == 2
        lease = claimed["due"]
        assert lease == due + timedelta(seconds=60)
        assert dispatch.dispatch_upload(
            key, org, send=later_failure, now=lease - timedelta(microseconds=1)
        ) == "skipped"
        assert dispatch.dispatch_upload(key, org, send=later_failure, now=lease) == "retry"
        newer = state(tenant)
        assert newer["attempts"] == 3 and newer["due"] == lease + timedelta(seconds=40)
        timeline.append(newer["due"])
        # The older publish returns success only after the newer claim's failure.

    assert dispatch.dispatch_upload(
        key_a, tenant.organization_id, send=slow_ack, now=due
    ) == "published"
    assert len(timeline) == 1 and inner_calls == [(key_a, tenant.organization_id)]
    current = state(tenant)
    assert current["attempts"] == 3 and current["due"] == timeline[0]
    assert receipt(current, a) == original_a and current["events"] == []
    assert state(other_tenant) == initial_b
    assert dispatch.reconcile_upload_dispatch(
        tenant.organization_id, send=service.process_ingestion_job, now=timeline[0]
    ) == {"published": 1, "retry": 0, "failed": 0, "skipped": 0, "errors": 0}
    complete_a = assert_finished(tenant, a, original_a, (3, 1, 1))
    assert complete_a["attempts"] == 4
    service.process_ingestion_job(key_a, tenant.organization_id)
    assert state(tenant) == complete_a
    assert dispatch.reconcile_upload_dispatch(
        other_tenant.organization_id, send=service.process_ingestion_job, now=initial_b["due"]
    )["published"] == 1
    complete_b = assert_finished(other_tenant, b, original_b, (2, 0, 0))
    assert complete_b["attempts"] == 2
    assert state(tenant) == complete_a and len(list(tmp_path.iterdir())) == 2


def test_ai05_cr03_exhaustion_replay_producer_exception_preserves_receipt(
    tenant, other_tenant, tmp_path, monkeypatch
):
    _fixture(tenant, other_tenant, tmp_path, monkeypatch)
    attempts = []

    def unavailable(key, org):
        attempts.append((key, org))
        raise ConnectionError("synthetic unavailable")

    monkeypatch.setattr(ingest, "enqueue_ingestion", unavailable)
    data = payload("alpha")
    key, status = submit(tenant, data)
    assert status == "queued"
    initial = state(tenant)
    original = receipt(initial, data)
    for delay in (20, 40, 80):
        due = state(tenant)["due"]
        assert dispatch.dispatch_upload(key, tenant.organization_id, send=unavailable,
                                        now=due) == "retry"
        assert state(tenant)["due"] == due + timedelta(seconds=delay)
    final_due = state(tenant)["due"]
    assert dispatch.dispatch_upload(key, tenant.organization_id, send=unavailable,
                                    now=final_due) == "failed"
    failed = state(tenant)
    assert failed["status"] == "failed" and failed["due"] is None
    assert failed["attempts"] == 4 and failed["events"] == []
    assert receipt(failed, data) == original
    assert [a[0] for a in failed["audit"]] == ["ingest.upload", "ingest.dispatch_exhausted"]
    assert failed["audit"][-1][2:] == (None, {"attempts": 4})
    assert dispatch.reconcile_upload_dispatch(
        tenant.organization_id, send=unavailable, now=final_due
    )["failed"] == 0
    assert len(attempts) == 4
    path = BASE + f"/dead-letter/{key}/replay"
    assert tenant.client.post(path, headers=tenant.headers["analyst"]).status_code == 403
    assert other_tenant.client.post(path, headers=other_tenant.headers[
        "administrator"
    ]).status_code == 404
    assert state(tenant) == failed
    rejected = tenant.client.post(path, headers=tenant.headers["administrator"])
    assert rejected.status_code == 503
    preserved = state(tenant)
    assert preserved["status"] == "failed" and preserved["due"] is None
    assert receipt(preserved, data) == original and preserved["events"] == []
    assert [a[0] for a in preserved["audit"]] == [
        "ingest.upload", "ingest.dispatch_exhausted", "ingest.replay_requested"
    ]
    assert len(attempts) == 5
    monkeypatch.setattr(ingest, "enqueue_ingestion", service.process_ingestion_job)
    response = tenant.client.post(path, headers=tenant.headers["administrator"])
    assert response.status_code == 202 and UUID(response.json()["id"]) == key
    completed = assert_finished(tenant, data, original, (3, 1, 1))
    assert [a[0] for a in completed["audit"]] == [
        "ingest.upload", "ingest.dispatch_exhausted", "ingest.replay_requested",
        "ingest.replay_requested",
    ]
    assert all(a[2] is not None for a in completed["audit"] if a[0] == "ingest.replay_requested")
    assert tenant.client.post(path, headers=tenant.headers["administrator"]).status_code == 409
    service.process_ingestion_job(key, tenant.organization_id)
    assert state(tenant) == completed
    with other_tenant.session() as db:
        assert db.scalars(select(IngestionJob)).all() == []
        assert db.scalars(select(SecurityEvent)).all() == []
    assert len(list(tmp_path.iterdir())) == 1
