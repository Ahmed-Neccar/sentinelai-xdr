from datetime import UTC, datetime, timedelta

from app.models import IngestionJob, SecurityEvent


def test_dashboard_ingestion_scope_and_backlog(tenant, other_tenant):
    now = datetime(2026, 12, 1, tzinfo=UTC)

    def read(org):
        response = org.client.get("/api/v1/dashboard/summary", headers=org.headers["analyst"])
        assert response.status_code == 200
        return response.json()["ingestion"]

    with tenant.session() as db:
        for i in range(12):
            db.add(
                IngestionJob(
                    status="queued" if i < 10 else "completed",
                    original_filename=f"sample-{i}.json",
                    created_at=now + timedelta(seconds=i),
                )
            )
        for i in (1, 2):
            db.add(
                SecurityEvent(
                    event_time=now + timedelta(seconds=i),
                    ingested_at=now + timedelta(seconds=10 - i),
                    event_type="auth.success",
                    dedup_key=f"demo-{i}",
                )
            )
        db.commit()

    metrics = read(tenant)
    assert metrics["queued"] == 10
    assert datetime.fromisoformat(metrics["oldest_queued_at"]) == now
    assert datetime.fromisoformat(metrics["latest_event_at"]) == now + timedelta(seconds=2)
    assert datetime.fromisoformat(metrics["latest_ingested_at"]) == now + timedelta(seconds=8)
    assert read(other_tenant) == {
        "queued": 0,
        "oldest_queued_at": None,
        "latest_event_at": None,
        "latest_ingested_at": None,
    }
