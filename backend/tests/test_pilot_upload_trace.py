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


def test_documented_fixture_evidence_and_read_only_reports(
    tenant, other_tenant, tmp_path, monkeypatch
):
    import re
    from pathlib import Path

    from app.core.bootstrap import seed_rules
    from app.models import CaseDetection, DetectionEvidence, SecurityEvent

    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.delenv("SENTINEL_AUTO_CASES", raising=False)
    with tenant.session() as db:
        seed_rules(db)
        db.commit()
    source = Path(__file__).resolve().parents[2] / "docs/pilot/fixtures.md"
    sample = re.findall(r"```json\s+(.*?)```", source.read_text(encoding="utf8"), re.S)
    assert len(sample) == 1
    client = tenant.client
    headers = tenant.headers["analyst"]
    ids = set()
    for expected in ((11, 1, 0), (0, 1, 11)):
        result = client.post(
            "/api/v1/ingest/upload",
            headers=headers,
            files={"file": ("pilot26.json", sample[0], "application/json")},
        )
        assert result.status_code == 202
        job = result.json()["id"]
        ids.add(job)
        data = client.get(f"/api/v1/ingest/jobs/{job}", headers=headers).json()
        assert data["status"] == "completed"
        stats = data["stats"]
        assert tuple(stats[k] for k in ("accepted", "quarantined", "duplicates")) == expected
        assert stats["quarantine_samples"][0]["row"] == 12
    assert len(ids) == 2
    with tenant.session() as db:
        logs = db.scalars(
            select(AuditLog.target_id).where(AuditLog.action == "ingest.upload")
        ).all()
        assert len(logs) == 2 and set(logs) == ids
        events = db.scalars(select(SecurityEvent)).all()
        assert len(events) == 11
        (control,) = [e for e in events if str(e.src_ip) == "192.0.2.40"]
        assert control.raw_payload.get("token") == "[redacted]"
        links = db.scalars(select(DetectionEvidence)).all()
        evidence = {str(e.id) for e in events if str(e.src_ip) == "192.0.2.30"}
        assert len(evidence) == len(links) == 8
        assert evidence == {str(link.event_id) for link in links}
        alert = db.scalars(select(CaseDetection.detection_id)).one()
        assert all(link.detection_id == alert for link in links)

    def ask(actor, question):
        return client.post(
            "/api/v1/event-search/natural", headers=actor, json={"question": question}
        )

    for prompt in (
        "alarmı açıkla",
        "explain alert",
        "show timeline",
        "riski değerlendir",
        "prepare executive report",
    ):
        response = ask(headers, f"{prompt} {alert}")
        assert response.status_code == 200
        report = response.json()
        assert report["execution"] == "disabled"
        assert {e["id"] for e in report["items"]} == evidence
        assert report["source_ids"] == [e["id"] for e in report["items"]]
        assert "synthetic-marker" not in response.text
    assert ask(other_tenant.headers["analyst"], f"explain alert {alert}").status_code == 404
    assert ask(headers, "show events in the last 25 hours").status_code == 422
    assert ask(headers, "delete events").status_code == 422
