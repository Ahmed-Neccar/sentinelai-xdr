"""Independent test-only retained CSV replay against disposable PostgreSQL."""

import csv
import io
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from app.core.config import settings
from app.ingestion import service
from app.models import IngestionJob, SecurityEvent
from sqlalchemy import select


def test_retained_csv_replay_keeps_cross_batch_identities_and_counters(
    tenant, other_tenant, tmp_path, monkeypatch
):
    """A failed detector can retry retained data, not a changed upload's contents."""
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    now = datetime.now(UTC).isoformat()
    stream = io.StringIO()
    writer = csv.writer(stream)
    writer.writerow(["event_time", "event_type", "dedup_key"])
    # 501 valid rows crosses the normal 500-row insertion batch. Two rows have
    # no dedup key and a later repeated key must not add another DB record.
    for index in range(501):
        if index in {0, 500}:
            writer.writerow([now, "net.conn"])
        else:
            writer.writerow([now, "net.conn", f"mix-csv-{index}"])
    writer.writerow([now, "net.conn", "mix-csv-1"])
    writer.writerow(["", "net.conn", "invalid-time"])
    payload = stream.getvalue().encode()
    calls = []

    def detector_fails(_db, job_id, **kwargs):
        calls.append((job_id, kwargs))
        raise RuntimeError("Synthetic detector outage")

    monkeypatch.setattr(service, "run_detection_for_job", detector_fails)
    admin = tenant.headers["administrator"]
    response = tenant.client.post(
        "/api/v1/ingest/upload",
        headers=admin,
        data={"adapter": "generic_csv"},
        files={"file": ("mix-cross-batch.csv", payload, "text/csv")},
    )
    assert response.status_code == 202, response.text
    job_id = UUID(response.json()["id"])
    url = f"/api/v1/ingest/jobs/{job_id}"

    def persisted():
        with tenant.session() as db:
            records = db.execute(
                select(SecurityEvent.id, SecurityEvent.dedup_key).where(
                    SecurityEvent.ingestion_job_id == job_id
                )
            ).all()
            return {row.id: row.dedup_key for row in records}

    def job_state():
        result = tenant.client.get(url, headers=admin)
        assert result.status_code == 200, result.text
        return result.json()

    first = job_state()
    assert first["status"] == "failed"
    assert tuple(first["stats"][k] for k in (
        "accepted", "duplicates", "quarantined"
    )) == (501, 1, 1)
    original = persisted()
    assert len(original) == 501
    assert sum(key is None for key in original.values()) == 2
    assert calls == [(job_id, {})]
    samples = first["stats"]["quarantine_samples"]
    assert len(samples) == 1 and samples[0]["row"] == 503
    with tenant.session() as db:
        stored = Path(db.get(IngestionJob, job_id).stored_path)
    assert stored.resolve().is_relative_to(tmp_path.resolve())
    # Edit only the disposable fixture file. It still exists inside the
    # authorized upload directory; path checks must remain in place.
    stored.write_text(
        f"event_time,event_type,dedup_key\n{now},net.conn,mix-replaced\n",
        encoding="utf-8",
    )

    def must_not_normalize(*_args, **_kwargs):
        raise AssertionError("Committed normalization must not be repeated")

    def detector_recovers(_db, actual_id, **kwargs):
        calls.append((actual_id, kwargs))
        return 0

    monkeypatch.setattr(service, "load_records", must_not_normalize)
    monkeypatch.setattr(service, "run_detection_for_job", detector_recovers)
    replay_url = f"/api/v1/ingest/dead-letter/{job_id}/replay"
    foreign = other_tenant.client.post(
        replay_url, headers=other_tenant.headers["administrator"]
    )
    assert foreign.status_code == 404
    retry = tenant.client.post(replay_url, headers=admin)
    assert retry.status_code == 202, retry.text
    assert retry.json()["id"] == str(job_id)
    complete = job_state()
    assert complete["status"] == "completed"
    assert complete["error"] is None
    assert tuple(complete["stats"][k] for k in (
        "accepted", "duplicates", "quarantined"
    )) == (501, 1, 1)
    assert complete["stats"]["quarantine_samples"] == samples
    assert persisted() == original
    assert calls == [(job_id, {}), (job_id, {"include_previous_job_events": True})]
    with other_tenant.session() as db:
        assert db.scalars(
            select(SecurityEvent.id).where(SecurityEvent.ingestion_job_id == job_id)
        ).all() == []
    assert tenant.client.post(replay_url, headers=admin).status_code == 409
