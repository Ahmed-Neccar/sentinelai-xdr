"""PostgreSQL regression: malformed synthetic persisted ingestion metadata."""
import json
from datetime import UTC, datetime
from uuid import UUID

import pytest
from app.ingestion import service
from app.models import IngestionJob, SecurityEvent
from sqlalchemy import select


@pytest.mark.parametrize(
    "metadata",
    [
        ["bad synthetic metadata"],
        "bad synthetic metadata",
        {
            "accepted": 0,
            "duplicates": 0,
            "quarantined": 1,
            "normalization_completed": True,
            "quarantine_samples": [None],
        },
    ],
    ids=["array", "string", "null-quarantine-item"],
)
def test_malformed_retained_metadata_fails_without_worker_exception_or_false_completion(
    tenant, tmp_path, monkeypatch, metadata,
):
    path = tmp_path / "synthetic.json"
    path.write_text(
        json.dumps([{"event_time": datetime.now(UTC).isoformat(), "event_type": "net.conn"}]),
        encoding="utf-8",
    )
    with tenant.session() as db:
        job = IngestionJob(
            original_filename=path.name,
            stored_path=str(path),
            adapter="generic_json",
            status="queued",
            stats=metadata,
        )
        db.add(job)
        db.commit()
        job_id = str(job.id)

    # Verify that actual PostgreSQL JSON round-trips this intentionally corrupted fixture.
    with tenant.session() as db:
        persisted = db.get(IngestionJob, UUID(job_id))
        assert persisted is not None and persisted.stats == metadata

    detections = []

    def fake_detector(*_args, **_kwargs):
        detections.append(True)
        return 0

    monkeypatch.setattr(service, "run_detection_for_job", fake_detector)
    # Safe contract: neither leak an exception into the worker nor claim success.
    # Preserve the controlled failed state and the original stored evidence.
    service.process_ingestion_job(job_id, tenant.organization_id)

    with tenant.session() as db:
        result = db.get(IngestionJob, UUID(job_id))
        assert result is not None
        assert result.status == "failed", result.status
        assert result.error
        assert result.completed_at is not None
        assert result.stats == metadata
        assert not detections
        stored = db.scalars(
            select(SecurityEvent).where(SecurityEvent.ingestion_job_id == UUID(job_id))
        ).all()
        assert stored == []


@pytest.mark.parametrize(
    "metadata",
    [
        ["bad synthetic metadata"],
        {"quarantine_samples": [None]},
        {"quarantine_samples": [{"row": True, "error": "bad"}]},
        {"quarantine_samples": [{"row": 0, "error": "bad"}]},
        {"quarantine_samples": [{"row": 1, "error": []}]},
    ],
)
def test_quarantine_read_reports_corrupt_data_and_preserves_tenant_boundary(
    tenant, other_tenant, metadata,
):
    with tenant.session() as db:
        job = IngestionJob(
            original_filename="synthetic.json",
            adapter="generic_json",
            status="failed",
            stats=metadata,
        )
        db.add(job)
        db.commit()
        job_id = str(job.id)

    route = f"/api/v1/ingest/jobs/{job_id}/quarantine"
    foreign = other_tenant.client.get(route, headers=other_tenant.headers["administrator"])
    assert foreign.status_code == 404
    result = tenant.client.get(route, headers=tenant.headers["administrator"])
    assert result.status_code == 409, result.text
    with tenant.session() as db:
        persisted = db.get(IngestionJob, UUID(job_id))
        assert persisted is not None and persisted.stats == metadata


def test_quarantine_read_preserves_well_formed_samples(tenant):
    samples = [{"row": 1, "error": "Synthetic row error"}]
    with tenant.session() as db:
        job = IngestionJob(
            original_filename="synthetic.json",
            adapter="generic_json",
            status="failed",
            stats={"quarantine_samples": samples},
        )
        db.add(job)
        db.commit()
        job_id = str(job.id)
    response = tenant.client.get(
        f"/api/v1/ingest/jobs/{job_id}/quarantine",
        headers=tenant.headers["administrator"],
    )
    assert response.status_code == 200
    assert response.json() == {"job_id": job_id, "items": samples}
