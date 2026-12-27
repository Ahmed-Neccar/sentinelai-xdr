"""Opt-in wall-clock search benchmark for an isolated test database."""
import os
from datetime import UTC, datetime, timedelta
from time import monotonic, sleep
from uuid import uuid4

import pytest
from app.models import SecurityEvent
from sqlalchemy import insert, select

from conftest import PASSWORD


@pytest.mark.skipif(os.getenv("C4_TIMED") != "1", reason="35 minute isolated run")
def test_timed_search(tenant):
    expected = []
    epoch = datetime.now(UTC)
    start = monotonic()
    with tenant.session() as db:
        for tick in range(2100):
            sleep(max(0, start + tick - monotonic()))
            rate = 20 if tick < 1800 else 100
            rows = []
            for n in range(rate):
                key = uuid4()
                rows.append(dict(id=key, organization_id=tenant.organization_id,
                                 event_time=epoch + timedelta(seconds=tick, microseconds=n),
                                 host_id=f"c4-{len(expected) % 100:03}",
                                 event_type="net.conn", severity="informational"))
                expected.append(key)
            db.execute(insert(SecurityEvent), rows)
            db.commit()
            assert monotonic() < start + tick + 1
        sleep(max(0, start + 2100 - monotonic()))
        ids = db.scalars(select(SecurityEvent.id).where(
            SecurityEvent.organization_id == tenant.organization_id,
            SecurityEvent.host_id.like("c4-%"))).all()
        assert len(ids) == len(set(expected)) == 66000
        assert set(ids) == set(expected)
    # The initial access token expires during the 35-minute write phase.
    # Authenticate normally before timing searches, without changing the TTL.
    login = tenant.client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": tenant.slug,
            "email": tenant.emails["analyst"],
            "password": PASSWORD,
        },
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    timings = []
    for host in range(100):
        before = monotonic()
        response = tenant.client.get("/api/v1/events", headers=headers,
                                     params={"q": f"c4-{host:03}", "page_size": 20})
        timings.append(monotonic() - before)
        assert response.status_code == 200
        data = response.json()
        assert data["total"] == 660
        assert [item["id"] for item in data["items"]] == [
            str(key) for key in expected[host::100][::-1][:20]]
    p95 = sorted(timings)[94]
    print(f"66000 IDs matched, 100 searches, p95={p95 * 1000:.2f} ms")
    assert p95 < 2
