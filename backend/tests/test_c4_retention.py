"""C4-19: compare expired uploads and derived data in two synthetic organizations."""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

from app.core.bootstrap import seed_rules
from app.core.config import settings
from app.models import (
    AuditLog,
    Case,
    CaseDetection,
    Detection,
    DetectionEvidence,
    IngestionJob,
    SecurityEvent,
    SystemSetting,
)
from app.workers.tasks import cleanup_expired_events_task
from sqlalchemy import select


def test_retention_preserves_case_and_audit_only_for_expired_input(
    tenant, other_tenant, monkeypatch, tmp_path
):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.delenv("SENTINEL_AUTO_CASES", raising=False)
    source = Path(__file__).resolve().parents[2] / "docs/pilot/fixtures.md"
    (sample,) = re.findall(r"```json\s+(.*?)```", source.read_text(encoding="utf8"), re.S)
    then = datetime.now(UTC) - timedelta(days=10)
    inputs = []
    for owner, days in [(tenant, 7), (other_tenant, 30)]:
        with owner.session() as db:
            seed_rules(db)
            for key in ("retention", "upload_retention"):
                db.add(SystemSetting(key=key, value={"days": days}))
            db.commit()
        response = owner.client.post(
            "/api/v1/ingest/upload",
            headers=owner.headers["analyst"],
            files={"file": ("matrix.json", sample, "application/json")},
        )
        assert response.status_code == 202
        job_id = UUID(response.json()["id"])
        with owner.session() as db:
            job = db.get(IngestionJob, job_id)
            assert job.status == "completed"
            file = Path(job.stored_path)
            assert file.is_file() and file.is_relative_to(tmp_path)
            job.created_at = then
            events = db.scalars(select(SecurityEvent)).all()
            assert len(events) == 11
            for event in events:
                event.ingested_at = then
                assert "synthetic-marker" not in json.dumps(event.raw_payload)
            link = db.scalars(select(CaseDetection)).one()
            inputs.append((owner, job_id, file, link.case_id, link.detection_id))
            assert len(db.scalars(select(DetectionEvidence)).all()) == 8
            db.commit()

    cleanup_expired_events_task(batch_size=3)
    for owner, job_id, file, case_id, detection_id in inputs:
        expired = owner is tenant
        with owner.session() as db:
            job = db.get(IngestionJob, job_id)
            assert (job.stored_path is None) == expired
            assert file.exists() != expired
            assert len(db.scalars(select(SecurityEvent)).all()) == (0 if expired else 11)
            assert len(db.scalars(select(DetectionEvidence)).all()) == (0 if expired else 8)
            assert db.get(Case, case_id) is not None
            assert db.get(Detection, detection_id) is not None
            logs = db.scalars(select(AuditLog)).all()
            assert any(log.action == "ingest.upload" for log in logs)
            assert all("synthetic-marker" not in str(log.details) for log in logs)
            deleted = [log.details for log in logs if log.action == "retention.events_deleted"]
            assert sum(item["records_deleted"] for item in deleted) == (11 if expired else 0)
            removed = [log.details for log in logs if log.action == "retention.uploads_deleted"]
            assert sum(item["files_deleted"] for item in removed) == int(expired)
        integrity = owner.client.get(
            "/api/v1/audit-logs/integrity", headers=owner.headers["auditor"]
        )
        assert integrity.json()["ok"] is True
