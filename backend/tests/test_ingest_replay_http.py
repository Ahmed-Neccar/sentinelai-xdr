"""A failed job can be retried once from its retained file, never another tenant's."""

import json

from app.core.config import settings
from app.models import AuditLog, IngestionJob, SecurityEvent
from sqlalchemy import select


def test_failed_job_replay_and_missing_file(tenant, other_tenant, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    rows = [{"event_time": "2026-12-01T00:00:00Z", "event_type": "net.conn", "dedup_key": "same"}]
    client = tenant.client
    admin = tenant.headers["administrator"]
    # Simulate a transient worker failure before the upload was processed.
    from app.api.v1 import ingest

    real_enqueue = ingest.enqueue_ingestion
    monkeypatch.setattr(ingest, "enqueue_ingestion", lambda *_: None)
    response = client.post(
        "/api/v1/ingest/upload",
        headers=admin,
        files={"file": ("replay.json", json.dumps(rows), "application/json")},
    )
    assert response.status_code == 202, response.text
    job_id = response.json()["id"]
    with tenant.session() as db:
        job = db.scalars(select(IngestionJob)).one()
        job.status = "failed"
        job.error = "Synthetic transient error"
        db.commit()

    base = "/api/v1/ingest/dead-letter"
    path = f"{base}/{job_id}/replay"
    assert [row["id"] for row in client.get(base, headers=admin).json()] == [job_id]
    assert other_tenant.client.get(base, headers=other_tenant.headers["administrator"]).json() == []
    assert (
        other_tenant.client.post(path, headers=other_tenant.headers["administrator"]).status_code
        == 404
    )
    assert client.post(path, headers=tenant.headers["analyst"]).status_code == 403

    monkeypatch.setattr(ingest, "enqueue_ingestion", real_enqueue)
    result = client.post(path, headers=admin)
    assert result.status_code == 202, result.text
    assert result.json()["id"] == job_id and result.json()["status"] == "completed"
    assert result.json()["stats"]["accepted"] == 1
    assert client.get(base, headers=admin).json() == []
    assert client.post(path, headers=admin).status_code == 409
    with tenant.session() as db:
        assert len(db.scalars(select(SecurityEvent)).all()) == 1
        assert (
            db.scalars(select(AuditLog).where(AuditLog.action == "ingest.replay_requested"))
            .one()
            .target_id
            == job_id
        )

    # Retention may delete the original file; never change this failed job to queued.
    from pathlib import Path

    monkeypatch.setattr(ingest, "enqueue_ingestion", lambda *_: None)
    client.post(
        "/api/v1/ingest/upload",
        headers=admin,
        files={"file": ("missing.json", json.dumps(rows), "application/json")},
    )
    with tenant.session() as db:
        job = db.scalars(select(IngestionJob).where(IngestionJob.status == "queued")).one()
        missing = job.id
        Path(job.stored_path).unlink()
    from app.ingestion.service import process_ingestion_job

    process_ingestion_job(missing, tenant.organization_id)
    assert client.post(f"{base}/{missing}/replay", headers=admin).status_code == 409
    with tenant.session() as db:
        assert db.get(IngestionJob, missing).status == "failed"
