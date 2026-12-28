"""Test-only RED: malformed synthetic persisted ingestion metadata."""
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
    # The candidate should preserve a controlled failed state; this test is expected RED.
    service.process_ingestion_job(job_id, tenant.organization_id)

    with tenant.session() as db:
        result = db.get(IngestionJob, UUID(job_id))
        assert result is not None
        assert result.status == "failed", result.status
        assert result.error
        assert result.completed_at is not None
        assert not detections
        stored = db.scalars(
            select(SecurityEvent).where(SecurityEvent.ingestion_job_id == UUID(job_id))
        ).all()
        assert stored == []
