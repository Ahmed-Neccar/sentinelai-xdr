"""Disposable PostgreSQL/API regression for row-local container adapter failures."""

import hashlib
import json
from datetime import UTC, datetime
from uuid import UUID

import pytest
from app.core.config import settings
from app.main import app
from app.models import IngestionJob, SecurityEvent
from fastapi.testclient import TestClient
from sqlalchemy import select, text

BASE = "/api/v1"
COUNTS = ("accepted", "duplicates", "quarantined")
STAMP = "2026-01-01T12:00:00Z"
NANOS = 1767268800000000000


def _digest(value):
    return hashlib.sha256(json.dumps(value).encode()).hexdigest()


def _fixture(adapter, case):
    if adapter == "docker_events":
        first = dict(Type="container", Action="start", Actor={"ID": "lab-a"}, timeNano=NANOS)
        last = dict(
            Type="container", Action="stop", Actor={"ID": "lab-b"}, timeNano=NANOS + 10**9
        )
        bad = dict(first, Actor={"ID": "lab-bad"})
        if case == "actor":
            bad["Actor"] = ["synthetic-invalid-object"]
        elif case == "timestamp":
            bad["timeNano"] = -1
        else:
            bad["timeNano"] = 10**30
        expected = {
            _digest(["container", "lab-a", "start", NANOS]): (
                "docker.container.start", "informational", "lab-a",
            ),
            _digest(["container", "lab-b", "stop", NANOS + 10**9]): (
                "docker.container.stop", "informational", "lab-b",
            ),
        }
    else:
        first = dict(
            auditID="lab-a", stage="ResponseComplete", verb="get", stageTimestamp=STAMP,
            user={"username": "lab-user"}, responseStatus={"code": 200},
            objectRef={"namespace": "lab", "resource": "pods", "name": "a"},
        )
        last = dict(
            first, auditID="lab-b", verb="list", responseStatus={"code": 403},
            stageTimestamp="2026-01-01T12:00:01Z",
        )
        bad = dict(first, auditID="lab-bad")
        if case == "status":
            bad["responseStatus"] = {"code": 999}
        elif case == "object":
            bad["objectRef"] = ["synthetic-invalid-object"]
        else:
            bad["stageTimestamp"] = "not-a-timestamp"
        expected = {
            _digest(["lab-a", "ResponseComplete"]): ("kubernetes.get", "informational", "lab-a"),
            _digest(["lab-b", "ResponseComplete"]): ("kubernetes.list", "medium", "lab-b"),
        }
    return [first, bad, last], expected


def _source(org, adapter):
    response = org.client.post(
        BASE + "/data-sources",
        headers=org.headers["administrator"],
        json={"name": "Offline " + adapter, "source_type": "file"},
    )
    assert response.status_code == 201
    return response.json()["id"]


def _upload(client, org, source, adapter, key, content):
    response = client.post(
        BASE + "/ingest/upload",
        headers={**org.headers["administrator"], "Idempotency-Key": key},
        data={"adapter": adapter, "data_source_id": source},
        files={"file": ("lab.json", content, "application/json")},
    )
    with org.session() as db:
        job = db.scalars(select(IngestionJob).where(IngestionJob.idempotency_key == key)).one()
        job_id = str(job.id)
        assert str(job.data_source_id) == source
        stored = (
            job.status, job.error, tuple(job.stats.get(name) for name in COUNTS),
            job.stats.get("quarantine_samples", []), bool(job.completed_at),
        )
        stored_rows = db.scalars(select(SecurityEvent)).all()
        rows = {
            row.dedup_key: (
                str(row.id), str(row.ingestion_job_id), str(row.data_source_id),
                row.event_type, row.severity,
                row.attributes.get("actor_id") or row.attributes.get("audit_id"),
                row.event_time.astimezone(UTC).isoformat(), row.schema_version,
            )
            for row in stored_rows
        }
        assert len(stored_rows) == len(rows) == len({row[0] for row in rows.values()})
        assert int(db.scalar(text("SELECT current_setting('server_version_num')"))) >= 160000
        assert db.scalar(text(
            "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user"
        )) is False
    headers = org.headers["analyst"]
    api = org.client.get(BASE + "/ingest/jobs/" + job_id, headers=headers)
    quarantine = org.client.get(BASE + "/ingest/jobs/" + job_id + "/quarantine", headers=headers)
    source_reply = org.client.get(BASE + "/data-sources/" + source, headers=headers)
    assert api.status_code == quarantine.status_code == source_reply.status_code == 200
    body = api.json()
    assert (
        body["status"], body["error"], tuple(body["stats"].get(name) for name in COUNTS),
        quarantine.json()["items"], bool(body["completed_at"]),
    ) == stored
    assert body["data_source_id"] == source
    if response.status_code == 202:
        assert response.json()["id"] == job_id
    return {
        "http": response.status_code, "job_id": job_id, "job": stored, "rows": rows,
        "source_error": source_reply.json()["last_error"],
    }


@pytest.mark.parametrize(
    ("adapter", "case", "error"),
    [
        ("docker_events", "actor", "expected object"),
        ("docker_events", "timestamp", "invalid docker timestamp"),
        ("docker_events", "overflow", "invalid docker timestamp"),
        ("kubernetes_audit", "status", "invalid status"),
        ("kubernetes_audit", "object", "expected object"),
        ("kubernetes_audit", "schema", "Event does not match normalized schema v1: event_time"),
    ],
)
def test_container_mixed_upload_is_row_local(tenant, other_tenant, tmp_path, monkeypatch,
                                             adapter, case, error):
    # The API uses the real inline worker, no mocked normalizer/DB or external traffic.
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "job_runner", "inline")
    records, expected = _fixture(adapter, case)
    encoded = json.dumps(records)
    clean = json.dumps([records[0], records[2]])
    observations = []
    # Prevent an uncaught worker exception from hiding the persisted failed-job state.
    with TestClient(app, raise_server_exceptions=False) as client:
        for org, other in ((tenant, other_tenant), (other_tenant, tenant)):
            source = _source(org, adapter)
            first = _upload(client, org, source, adapter, "mixed-first", encoded)
            retry = _upload(client, org, source, adapter, "mixed-retry", encoded)
            valid = _upload(client, org, source, adapter, "valid-only", clean)
            malformed_file = _upload(client, org, source, adapter, "bad-json", '{"broken":')
            for result in (first, retry, valid, malformed_file):
                path = BASE + "/ingest/jobs/" + result["job_id"]
                assert other.client.get(path, headers=other.headers["analyst"]).status_code == 404
                quarantine = other.client.get(
                    path + "/quarantine", headers=other.headers["analyst"]
                )
                assert quarantine.status_code == 404
            with other.session() as db:
                assert db.get(IngestionJob, UUID(first["job_id"])) is None
                assert all(db.get(SecurityEvent, UUID(row[0])) is None
                           for row in valid["rows"].values())
            observations.append((source, first, retry, valid, malformed_file))
            # Only synthetic metadata; the captured red-test log exposes both tenant snapshots.
            for label, result in (
                ("mixed-first", first), ("mixed-retry", retry),
                ("valid-only", valid), ("bad-json", malformed_file),
            ):
                print("AI02_CONTAINER_OBS", json.dumps({
                    "adapter": adapter, "case": case, "tenant": str(org.organization_id),
                    "source": source, "attempt": label, "http": result["http"],
                    "job_id": result["job_id"], "job": result["job"],
                    "source_error": result["source_error"], "db_count": len(result["rows"]),
                    "ids": {key: row[:2] for key, row in result["rows"].items()},
                }, sort_keys=True))

    # Check the valid-only and whole-file failure controls even on the unfixed source.
    for source, _first, _retry, valid, malformed_file in observations:
        assert valid["http"] == 202 and valid["job"][0] == "completed", observations
        assert valid["job"][1] is None and valid["job"][3] == []
        assert set(valid["rows"]) == set(expected), observations
        assert valid["source_error"] is None
        for key, row in valid["rows"].items():
            assert row[2] == source and row[3:6] == expected[key]
            assert row[6] == datetime.fromisoformat(
                STAMP if expected[key][2] == "lab-a" else "2026-01-01T12:00:01Z"
            ).astimezone(UTC).isoformat()
            assert row[7] == 1
        assert malformed_file["http"] == 202
        assert malformed_file["job"][0] == "failed"
        assert malformed_file["job"][1] and malformed_file["job"][2] == (0, 0, 0)
        assert malformed_file["job"][3] == [] and malformed_file["rows"] == valid["rows"]
        assert malformed_file["job"][4]

    # Compare both tenants' outcomes only after collecting all actual DB/API evidence.
    sample = [{"row": 2, "error": error}]
    for source, first, retry, valid, malformed_file in observations:
        assert (first["http"], first["job"], first["source_error"]) == (
            202, ("completed", None, (2, 0, 1), sample, True), "1 rows quarantined",
        ), observations
        assert (retry["http"], retry["job"], retry["source_error"]) == (
            202, ("completed", None, (0, 2, 1), sample, True), "1 rows quarantined",
        ), observations
        assert valid["job"][2] == (0, 2, 0), observations
        assert set(first["rows"]) == set(expected)
        assert first["rows"] == retry["rows"] == valid["rows"] == malformed_file["rows"]
        assert all(row[1] == first["job_id"] and row[2] == source
                   for row in first["rows"].values())
        assert len({r["job_id"] for r in (first, retry, valid, malformed_file)}) == 4
    left, right = (entry[1]["rows"] for entry in observations)
    assert set(left) == set(right)
    assert {v[0] for v in left.values()}.isdisjoint({v[0] for v in right.values()})
