"""CR-03: durable acceptance across an injected publish failure (disposable PG)."""

import json
from pathlib import Path
from uuid import UUID

from app.api.v1 import ingest
from app.core.config import settings
from app.main import app
from app.models import AuditLog, IngestionJob, SecurityEvent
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
