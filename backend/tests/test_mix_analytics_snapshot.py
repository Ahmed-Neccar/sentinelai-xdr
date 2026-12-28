"""Independent read consistency using only disposable synthetic tenant fixtures."""

import csv
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from app.db.session import engine
from app.models import Case, Detection, SecurityEvent
from sqlalchemy import delete, event


def add_snapshot(t, stamp, level):
    with t.session() as db:
        db.add(SecurityEvent(
            organization_id=t.organization_id, id=uuid4(),
            event_time=stamp, ingested_at=stamp + timedelta(seconds=2),
            severity=level, host_id="mix-synthetic", event_type="lab",
        ))
        db.add(Detection(
            organization_id=t.organization_id, fingerprint=str(uuid4()),
            created_at=stamp, title="mix-synthetic", severity=level, detector_kind="rule",
        ))
        db.add(Case(organization_id=t.organization_id, title="mix-synthetic", status="new"))
        db.commit()


@pytest.mark.parametrize("path", [
    "dashboard/summary", "reports/summary", "reports/summary?format=csv",
])
def test_mix_snapshot_survives_concurrent_delete(tenant, other_tenant, path):
    stamp = datetime.now(UTC) - timedelta(minutes=7)
    add_snapshot(tenant, stamp, "high")
    add_snapshot(other_tenant, stamp, "critical")
    fired = []

    def remove_after_first_snapshot(conn, cursor, statement, *args):
        lowered = statement.lower()
        if not fired and "count(" in lowered and "from security_events" in lowered:
            fired.append(True)
            with tenant.session() as db:
                for model in (Detection, Case, SecurityEvent):
                    db.execute(delete(model).where(model.organization_id == tenant.organization_id))
                db.commit()

    event.listen(engine, "after_cursor_execute", remove_after_first_snapshot)
    try:
        response = tenant.client.get("/api/v1/" + path, headers=tenant.headers["analyst"])
    finally:
        event.remove(engine, "after_cursor_execute", remove_after_first_snapshot)
    assert fired == [True] and response.status_code == 200
    counts = {"event_count": 1, "detection_count": 1, "open_cases": 1}
    if "format=csv" in path:
        assert dict(csv.reader(response.text.splitlines()[1:])) == {
            k: str(v) for k, v in counts.items()
        }
    else:
        result = response.json()
        assert {k: result[k] for k in counts} == counts
        assert result["severity_distribution"] == {"high": 1}
        assert datetime.fromisoformat(result["ingestion"]["latest_event_at"]) == stamp
        assert datetime.fromisoformat(
            result["ingestion"]["latest_ingested_at"]
        ) == stamp + timedelta(seconds=2)

    for org, expected, distribution in (
        (tenant, 0, {}), (other_tenant, 1, {"critical": 1}),
    ):
        state = org.client.get("/api/v1/dashboard/summary", headers=org.headers["analyst"])
        assert state.status_code == 200
        data = state.json()
        assert all(data[k] == expected for k in counts)
        assert data["severity_distribution"] == distribution
