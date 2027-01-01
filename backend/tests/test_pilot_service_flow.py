"""Synthetic ASGI checks using the existing migrated, disposable tenant fixtures."""

import csv
import json
from datetime import UTC, datetime
from math import ceil
from statistics import median
from time import perf_counter_ns
from uuid import uuid4

import pytest
from app.core.config import settings
from app.models import DataSource, IngestionJob

ROOT = "/api/v1/"


def test_pilot_readiness_smoke(tenant, capsys, monkeypatch):
    # Isolate the measured API + PostgreSQL path from the separate broker rehearsal.
    monkeypatch.setattr(settings, "job_runner", "inline")
    monkeypatch.setattr(settings, "redis_url", None)
    samples = []
    for index in range(33):
        start = perf_counter_ns()
        response = tenant.client.get(ROOT + "ready")
        ms = (perf_counter_ns() - start) / 1_000_000
        assert response.status_code == 200
        result = response.json()
        assert result["status"] == "ready" and result["database"] is True
        if index >= 3:
            samples.append(ms)
    assert len(samples) == 30
    p95 = sorted(samples)[ceil(0.95 * len(samples)) - 1]
    with capsys.disabled():
        print(f"\nSynthetic ASGI + PG /ready 30/30 after 3 warmups, "
              f"median={median(samples):.2f}ms p95={p95:.2f}ms")


@pytest.mark.parametrize("path", ["ingest/jobs", "data-sources"])
def test_ingestion_page_contract(tenant, path):
    headers = tenant.headers["analyst"]
    first = tenant.client.get(ROOT + path, headers=headers)
    assert first.status_code == 200 and first.json()["page"] == 1
    for page in (0, -1):
        bad = tenant.client.get(ROOT + path, headers=headers, params={"page": page})
        assert bad.status_code == 422


def test_stable_import_pages_for_same_timestamp(tenant):
    keys = sorted([uuid4(), uuid4()], reverse=True)
    stamp = datetime.now(UTC)
    with tenant.session() as db:
        for key in reversed(keys):
            db.add(DataSource(
                id=key, organization_id=tenant.organization_id,
                name=str(key), source_type="file", created_at=stamp,
            ))
            db.add(IngestionJob(
                id=key, organization_id=tenant.organization_id, created_at=stamp,
                original_filename="synthetic.json",
            ))
        db.commit()
    for path in ("data-sources", "ingest/jobs"):
        ids = []
        for page in (1, 2):
            result = tenant.client.get(
                ROOT + path, headers=tenant.headers["analyst"],
                params={"page": page, "page_size": 1},
            )
            assert result.status_code == 200
            ids.append(result.json()["items"][0]["id"])
        assert ids == list(map(str, keys))


def read(t, path):
    result = t.client.get(ROOT + path, headers=t.headers["analyst"])
    assert result.status_code == 200
    return result.json()


def test_batch_boundaries_retry_and_separate_tenant_totals(
    tenant, other_tenant, tmp_path, monkeypatch, capsys,
):
    monkeypatch.setattr(settings, "job_runner", "inline")
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "ml_scoring_enabled", False)
    stamp = datetime.now(UTC).isoformat()

    def submit(t, count, role="analyst"):
        rows = [
            {"event_time": stamp, "event_type": "lab.record", "host_id": t.slug,
             "dedup_key": f"sample-{i}"} for i in range(count)
        ]
        # Cross the 500-row insertion boundary, then repeat a row and add an invalid one.
        rows.extend([rows[0], {"event_type": "lab.missing_time"}])
        return t.client.post(
            ROOT + "ingest/upload",
            headers={**t.headers[role], "Idempotency-Key": "pilot-retry"},
            files={"file": ("synthetic.json", json.dumps(rows).encode(), "application/json")},
        )

    assert submit(tenant, 1, "auditor").status_code == 403
    assert read(tenant, "ingest/jobs")["total"] == 0
    for t, other, count in ((tenant, other_tenant, 1001), (other_tenant, tenant, 3)):
        start = perf_counter_ns()
        received = submit(t, count)
        assert received.status_code == 202
        job_id = received.json()["id"]
        job = read(t, "ingest/jobs/" + job_id)
        elapsed = (perf_counter_ns() - start) / 1_000_000
        assert job["status"] == "completed" and job["error"] is None
        stats = job["stats"]
        assert stats["accepted"] == count
        assert stats["duplicates"] == stats["quarantined"] == 1
        assert stats["detections_created"] == 0
        quarantine = read(t, f"ingest/jobs/{job_id}/quarantine")
        assert [row["row"] for row in quarantine["items"]] == [count + 2]
        retry = submit(t, count)
        assert retry.status_code == 202 and retry.json()["id"] == job_id
        assert read(t, "ingest/jobs")["total"] == 1
        assert other.client.get(
            ROOT + "ingest/jobs/" + job_id, headers=other.headers["analyst"],
        ).status_code == 404
        keys = []
        for page in range(1, ceil(count / 100) + 1):
            data = read(t, f"events?page_size=100&page={page}")
            assert data["total"] == count
            for event in data["items"]:
                assert event["ingestion_job_id"] == job_id and event["host_id"] == t.slug
                keys.append(event["dedup_key"])
        assert len(keys) == count
        assert set(keys) == {f"sample-{i}" for i in range(count)}
        for path in ("dashboard/summary", "reports/summary"):
            summary = read(t, path)
            assert summary["event_count"] == count and summary["detection_count"] == 0
        csv_report = t.client.get(
            ROOT + "reports/summary?format=csv", headers=t.headers["analyst"],
        )
        assert csv_report.status_code == 200
        assert dict(csv.reader(csv_report.text.splitlines()[1:]))["event_count"] == str(count)
        with capsys.disabled():
            print(f"\nSynthetic ASGI + PG {count + 2} input, {count} unique, "
                  f"1 duplicate, 1 invalid, submit to confirmed job={elapsed:.2f}ms")
    assert read(tenant, "dashboard/summary")["event_count"] == 1001
    assert read(other_tenant, "dashboard/summary")["event_count"] == 3
