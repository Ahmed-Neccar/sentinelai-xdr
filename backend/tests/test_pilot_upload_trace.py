"""An upload can be traced to exactly one tenant-local job, including on retries."""

from app.core.config import settings
from app.models import AuditLog
from sqlalchemy import select


def test_upload_audit_identity(tenant, other_tenant, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))

    def upload(owner, key, role="analyst"):
        return owner.client.post(
            "/api/v1/ingest/upload",
            headers={**owner.headers[role], "Idempotency-Key": key},
            files={"file": ("same.json", "[]", "application/json")},
        )

    def targets(owner):
        with owner.session() as db:
            return db.scalars(
                select(AuditLog.target_id).where(
                    AuditLog.action == "ingest.upload", AuditLog.target_type == "ingestion_job"
                )
            ).all()

    assert upload(tenant, "not-allowed", "auditor").status_code == 403
    assert targets(tenant) == []
    first = upload(tenant, "job-a")
    assert first.status_code == 202
    job_id = first.json()["id"]
    assert upload(tenant, "job-a").json()["id"] == job_id
    assert targets(tenant) == [job_id]
    second = upload(tenant, "job-b").json()["id"]
    foreign = upload(other_tenant, "job-a").json()["id"]
    assert len({job_id, second, foreign}) == 3
    assert sorted(targets(tenant)) == sorted([job_id, second])
    assert targets(other_tenant) == [foreign]
