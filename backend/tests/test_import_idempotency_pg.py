"""W031: first-job upload idempotency on a real, tenant-scoped PostgreSQL database."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier, Lock
from uuid import UUID

import pytest
from app.api.v1 import ingest
from app.core.config import settings
from app.db.session import engine
from app.ingestion import service
from app.main import app
from app.models import AuditLog, IngestionJob, SecurityEvent
from fastapi.testclient import TestClient
from sqlalchemy import event, select

BASE = "/api/v1/ingest"
KEY = "w031-first-job"


@pytest.fixture
def dispatched(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "job_runner", "inline")
    # Exercise real DB, parsing, normalization and ingestion; no model/provider.
    monkeypatch.setattr(service, "run_detection_for_job", lambda *args, **kwargs: 0)
    original = ingest.enqueue_ingestion
    calls = []

    def spy(job_id, org_id):
        calls.append((job_id, org_id))
        original(job_id, org_id)

    monkeypatch.setattr(ingest, "enqueue_ingestion", spy)
    return calls


def _payload(marker):
    row = {
        "event_time": "2026-12-28T00:00:00Z",
        "event_type": "net.conn",
        "dedup_key": marker,
    }
    return json.dumps([row, row, {"event_type": "net.conn"}]).encode()


def _upload(client, owner, payload, filename, key=KEY, role="analyst"):
    response = client.post(
        f"{BASE}/upload",
        headers={**owner.headers[role], "Idempotency-Key": key},
        files={"file": (filename, payload, "application/json")},
    )
    return response


def _ok(response):
    assert response.status_code == 202, response.text
    return response.json()


def _read_job(owner, job_id):
    response = owner.client.get(
        f"{BASE}/jobs/{job_id}", headers=owner.headers["analyst"]
    )
    assert response.status_code == 200, response.text
    return response.json()


def _snapshot(owner, expected):
    """Reconcile API, RLS-visible rows, local files and the upload audit trail."""
    with owner.session() as db:
        jobs = db.scalars(select(IngestionJob)).all()
        events = db.scalars(select(SecurityEvent)).all()
        audits = db.scalars(select(AuditLog).where(AuditLog.action == "ingest.upload")).all()
        assert {str(j.id) for j in jobs} == set(expected)
        assert {a.target_id for a in audits} == set(expected)
        assert len(audits) == len(expected)
        assert all(j.organization_id == owner.organization_id for j in jobs)
        assert all(e.organization_id == owner.organization_id for e in events)
        assert all(a.organization_id == owner.organization_id for a in audits)
        snapshot = {}
        for job in jobs:
            job_id = str(job.id)
            key, name, payload, marker, counts = expected[job_id]
            accepted, duplicates, quarantined = counts
            assert (job.idempotency_key, job.original_filename) == (key, name)
            assert job.status == "completed"
            assert job.error is None
            assert job.completed_at is not None
            assert job.stored_path is not None
            assert Path(job.stored_path).read_bytes() == payload
            api = _read_job(owner, job_id)
            assert api["status"] == "completed"
            assert api["error"] is None
            assert api["stats"] == job.stats
            assert (
                job.stats["accepted"], job.stats["duplicates"], job.stats["quarantined"]
            ) == counts
            assert accepted + duplicates + quarantined == 3
            assert len(job.stats["quarantine_samples"]) == quarantined
            assert job.stats["quarantine_samples"][0]["row"] == 3
            assert job.stats["quarantine_samples"][0]["error"]
            own_events = [e for e in events if e.ingestion_job_id == job.id]
            assert len(own_events) == accepted
            assert all(e.dedup_key == marker for e in own_events)
            audit = next(a for a in audits if a.target_id == job_id)
            assert audit.target_type == "ingestion_job"
            assert audit.actor_id == job.created_by
            assert audit.details == {"filename": name, "adapter": "generic_json"}
            snapshot[job_id] = (
                job.stored_path, job.stats, tuple(e.id for e in own_events), audit.id
            )
        assert len(events) == sum(item[4][0] for item in expected.values())
        return snapshot


def _not_visible(owner, job_id):
    response = owner.client.get(
        f"{BASE}/jobs/{job_id}", headers=owner.headers["analyst"]
    )
    assert response.status_code == 404


def test_w031_first_job_same_and_different_payload(tenant, other_tenant, dispatched, tmp_path):
    first_payload = _payload("w031-shared")
    second_payload = _payload("w031-different")
    first = _ok(_upload(tenant.client, tenant, first_payload, "first.json"))
    job = first["id"]
    expected = {job: (KEY, "first.json", first_payload, "w031-shared", (1, 1, 1))}
    before = _snapshot(tenant, expected)

    for payload, filename in [(first_payload, "first.json"), (second_payload, "other.json")]:
        retry = _ok(_upload(tenant.client, tenant, payload, filename))
        assert retry["id"] == job
        assert retry["original_filename"] == "first.json"
        assert retry["status"] == "completed"
        assert _snapshot(tenant, expected) == before
        assert len(list(tmp_path.iterdir())) == 1
    assert _upload(tenant.client, tenant, first_payload, "first.json",
                   role="auditor").status_code == 403
    assert _snapshot(tenant, expected) == before

    foreign = _ok(_upload(other_tenant.client, other_tenant, first_payload, "first.json"))
    foreign_id = foreign["id"]
    assert foreign_id != job
    foreign_expected = {
        foreign_id: (KEY, "first.json", first_payload, "w031-shared", (1, 1, 1))
    }
    foreign_snapshot = _snapshot(other_tenant, foreign_expected)
    _not_visible(tenant, foreign_id)
    _not_visible(other_tenant, job)
    assert _snapshot(tenant, expected) == before

    # A new key creates a new job, but event dedup remains tenant-local.
    new_key = KEY + "-new"
    new = _ok(_upload(tenant.client, tenant, first_payload, "first.json", key=new_key))
    new_id = new["id"]
    assert len({job, foreign_id, new_id}) == 3
    expected[new_id] = (new_key, "first.json", first_payload, "w031-shared", (0, 2, 1))
    assert _snapshot(tenant, expected)[job] == before[job]
    assert _snapshot(other_tenant, foreign_expected) == foreign_snapshot
    assert dispatched == [
        (UUID(job), tenant.organization_id),
        (UUID(foreign_id), other_tenant.organization_id),
        (UUID(new_id), tenant.organization_id),
    ]
    assert len(list(tmp_path.iterdir())) == 3


def _race(requests):
    """Two independent ASGI portals reach the real advisory-lock SQL concurrently."""
    barrier = Barrier(2, timeout=20)
    guard = Lock()
    arrivals = []

    def before_execute(conn, _cursor, statement, _params, _context, _many):
        if "pg_advisory_xact_lock(hashtextextended" not in statement.lower():
            return
        with guard:
            if len(arrivals) >= 2:
                return
            arrivals.append(id(conn))
        barrier.wait()

    def submit(owner, payload, name):
        # The tenant fixture already ran app startup; avoid a second concurrent bootstrap.
        client = TestClient(app)
        try:
            return _ok(_upload(client, owner, payload, name))
        finally:
            client.close()

    event.listen(engine, "before_cursor_execute", before_execute)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(submit, *args) for args in requests]
            results = [future.result(timeout=45) for future in futures]
    finally:
        event.remove(engine, "before_cursor_execute", before_execute)
    assert len(set(arrivals)) == 2
    return results


@pytest.mark.parametrize("same_payload", [True, False], ids=["same-payload", "different-payload"])
def test_w031_concurrent_same_key(tenant, dispatched, tmp_path, same_payload):
    left = _payload("w031-left")
    right = left if same_payload else _payload("w031-right")
    right_name = "left.json" if same_payload else "right.json"
    a, b = _race([(tenant, left, "left.json"), (tenant, right, right_name)])
    assert a["id"] == b["id"]
    assert a["original_filename"] == b["original_filename"]
    winner = a["original_filename"]
    assert winner in {"left.json", right_name}
    payload, marker = (left, "w031-left") if winner == "left.json" else (right, "w031-right")
    job = a["id"]
    expected = {job: (KEY, winner, payload, marker, (1, 1, 1))}
    _snapshot(tenant, expected)
    assert dispatched == [(UUID(job), tenant.organization_id)]
    assert len(list(tmp_path.iterdir())) == 1


def test_w031_concurrent_cross_tenant_same_key(tenant, other_tenant, dispatched, tmp_path):
    payload = _payload("w031-shared")
    a, b = _race([(tenant, payload, "same.json"), (other_tenant, payload, "same.json")])
    assert a["id"] != b["id"]
    for owner, response in [(tenant, a), (other_tenant, b)]:
        expected = {response["id"]: (KEY, "same.json", payload, "w031-shared", (1, 1, 1))}
        _snapshot(owner, expected)
    _not_visible(tenant, b["id"])
    _not_visible(other_tenant, a["id"])
    assert set(dispatched) == {
        (UUID(a["id"]), tenant.organization_id),
        (UUID(b["id"]), other_tenant.organization_id),
    }
    assert len(dispatched) == 2
    assert len(list(tmp_path.iterdir())) == 2
