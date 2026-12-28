"""Mix independent container quarantine acceptance; all events are synthetic."""
import json
from uuid import UUID

import pytest
from app.core.config import settings
from app.models import SecurityEvent
from sqlalchemy import select, text


def sample(adapter):
    if adapter == "docker_events":
        def item(i):
            return {
                "Type": "container", "Action": "create",
                "Actor": {"ID": f"mix-synthetic-{i}"},
                "timeNano": 1770091506000000000 + i * 1000000000,
            }

        valid = [item(i) for i in range(3)]
        bad = [
            {**item(9), "Action": ["create"]},
            {**item(10), "Actor": {"ID": " "}},
            {**item(11), "timeNano": True},
        ]
    else:
        def item(i):
            return {
                "auditID": f"mix-synthetic-audit-{i}",
                "stage": "ResponseComplete", "verb": "get",
                "stageTimestamp": "2026-02-03T04:05:06Z",
                "user": {"username": "synthetic-example"},
                "responseStatus": {"code": 200},
            }

        valid = [item(i) for i in range(3)]
        bad = [
            {**item(9), "user": []},
            {**item(10), "responseStatus": {"code": True}},
            {**item(11), "objectRef": {"resource": 4}},
        ]
    return [valid[0], bad[0], valid[1], bad[1], valid[2], bad[2], valid[0]]


@pytest.mark.parametrize("adapter", ["docker_events", "kubernetes_audit"])
def test_mix_independent_mixed_container_replay(
    tenant, other_tenant, tmp_path, monkeypatch, adapter,
):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "job_runner", "inline")
    records = sample(adapter)
    distinct_ids = []
    for org, foreign in ((tenant, other_tenant), (other_tenant, tenant)):
        auth = org.headers["administrator"]
        source_response = org.client.post(
            "/api/v1/data-sources", headers=auth,
            json={"name": "Mix synthetic offline", "source_type": "file"},
        )
        assert source_response.status_code == 201
        source = source_response.json()["id"]

        def upload(key, org=org, foreign=foreign, auth=auth, source=source):
            response = org.client.post(
                "/api/v1/ingest/upload",
                headers={**auth, "Idempotency-Key": key},
                data={"adapter": adapter, "data_source_id": source},
                files={"file": ("mix-synthetic.json", json.dumps(records), "application/json")},
            )
            assert response.status_code == 202, response.text
            job = response.json()["id"]
            endpoint = f"/api/v1/ingest/jobs/{job}"
            state = org.client.get(endpoint, headers=org.headers["analyst"])
            quarantine = org.client.get(endpoint + "/quarantine", headers=auth)
            assert state.status_code == 200 and quarantine.status_code == 200
            details = state.json()
            assert details["status"] == "completed" and details["error"] is None
            assert sorted(x["row"] for x in quarantine.json()["items"]) == [2, 4, 6]
            foreign_state = foreign.client.get(endpoint, headers=foreign.headers["analyst"])
            assert foreign_state.status_code == 404
            return job, details["stats"]

        first, stats = upload("mix-first")
        assert tuple(stats[k] for k in ("accepted", "duplicates", "quarantined")) == (3, 1, 3)
        with org.session() as db:
            assert db.scalar(text(
                "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user"
            )) is False
            rows = db.scalars(select(SecurityEvent)).all()
            assert len(rows) == 3
            original = {str(row.id): row.dedup_key for row in rows}
            assert len(set(original.values())) == 3
            assert all(str(row.ingestion_job_id) == first for row in rows)
        second, stats = upload("mix-retry")
        assert first != second
        assert tuple(stats[k] for k in ("accepted", "duplicates", "quarantined")) == (0, 4, 3)
        with org.session() as db:
            rows = db.scalars(select(SecurityEvent)).all()
            assert {str(row.id): row.dedup_key for row in rows} == original
            assert all(str(row.ingestion_job_id) == first for row in rows)
        with foreign.session() as db:
            assert all(db.get(SecurityEvent, UUID(key)) is None for key in original)
        distinct_ids.append(set(original))
    assert distinct_ids[0].isdisjoint(distinct_ids[1])
