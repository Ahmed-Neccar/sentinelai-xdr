"""Independent AI-05 normalization/detection API acceptance on disposable PostgreSQL."""
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

from app.core.config import settings
from app.detection.builtin_rules import BUILTIN_RULES
from app.models import (
    Detection,
    DetectionEvidence,
    DetectionRule,
    DetectionRuleVersion,
    SecurityEvent,
)
from sqlalchemy import select, text


def upload(tenant, adapter, payload):
    headers = tenant.headers["administrator"]
    response = tenant.client.post(
        "/api/v1/ingest/upload",
        headers=headers,
        data={"adapter": adapter},
        files={"file": ("ai05-synthetic.log", payload.encode(), "application/json")},
    )
    assert response.status_code == 202, response.text
    job_id = response.json()["id"]
    status = tenant.client.get(f"/api/v1/ingest/jobs/{job_id}", headers=headers)
    assert status.status_code == 200
    quarantine = tenant.client.get(f"/api/v1/ingest/jobs/{job_id}/quarantine", headers=headers)
    assert quarantine.status_code == 200
    return status.json(), quarantine.json()["items"]


def counts(job):
    stats = job["stats"]
    return tuple(stats[k] for k in ("accepted", "duplicates", "quarantined"))


def assert_runtime(tenant):
    with tenant.session() as db:
        row = db.execute(text(
            "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
        )).one()
        assert tuple(row) == ("sentinel_runtime", False, False)


def test_ai05_zeek_jsonl_pg(tenant, tmp_path, monkeypatch):
    assert_runtime(tenant)
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    assert settings.job_runner == "inline"
    base = {"ts": 1770091506.125, "uid": "AI05-zeek-a", "id.orig_h": "192.0.2.11",
            "id.resp_h": "198.51.100.12", "id.orig_p": 0, "id.resp_p": 65535,
            "orig_bytes": "11", "resp_bytes": 31, "proto": "tcp", "conn_state": "SF"}
    second = {"ts": "2026-02-03T07:05:06.125+03:00", "uid": "AI05-zeek-b",
              "id": {"orig_h": "203.0.113.11", "resp_h": "203.0.113.12",
                     "orig_p": "1234", "resp_p": "443"},
              "orig_bytes": "00021", "resp_bytes": "9"}
    third = {**base, "uid": "AI05-zeek-c", "id.orig_p": True, "id.resp_p": 443.9,
             "orig_bytes": 4, "resp_bytes": 5}
    fourth = {**base, "uid": "AI05-zeek-d", "orig_bytes": None, "resp_bytes": ""}
    payload = [base, second, third, {**base, "uid": "bad-bool", "orig_bytes": True},
               {**base, "uid": "bad-negative", "resp_bytes": -1},
               {**base, "uid": "bad-time", "ts": 10**30}, 42, base, fourth]
    stream = "\n\n".join(json.dumps(row) for row in payload)
    job, quarantine = upload(tenant, "zeek_json", stream)
    assert job["status"] == "completed", job
    assert counts(job) == (4, 1, 4)
    assert [sample["row"] for sample in quarantine] == [4, 5, 6, 7]
    assert "orig_bytes" in quarantine[0]["error"]
    assert "resp_bytes" in quarantine[1]["error"]
    assert "ts" in quarantine[2]["error"]
    assert "object" in quarantine[3]["error"]
    with tenant.session() as db:
        rows = {row.dedup_key: row for row in db.scalars(select(SecurityEvent)).all()}
        assert set(rows) == {"AI05-zeek-a", "AI05-zeek-b", "AI05-zeek-c", "AI05-zeek-d"}
        a, b, c, d = (rows[f"AI05-zeek-{key}"] for key in "abcd")
        assert a.event_time == datetime.fromtimestamp(base["ts"], UTC)
        assert b.event_time == datetime.fromisoformat(second["ts"]).astimezone(UTC)
        assert (str(a.src_ip), str(a.dst_ip), a.src_port, a.dst_port) == (
            "192.0.2.11", "198.51.100.12", 0, 65535)
        assert (str(b.src_ip), str(b.dst_ip), b.src_port, b.dst_port) == (
            "203.0.113.11", "203.0.113.12", 1234, 443)
        assert (c.src_port, c.dst_port) == (None, None)
        assert [row.attributes["bytes"] for row in (a, b, c, d)] == [42, 30, 9, 0]
        assert all(row.event_type == "zeek.conn" and row.host_id is None
                   and row.ingestion_job_id == UUID(job["id"]) for row in rows.values())
        old_ids = {key: row.id for key, row in rows.items()}
    retry, again = upload(tenant, "zeek_json", stream)
    assert retry["status"] == "completed" and counts(retry) == (0, 5, 4)
    assert [x["row"] for x in again] == [4, 5, 6, 7]
    with tenant.session() as db:
        assert dict(db.execute(select(SecurityEvent.dedup_key, SecurityEvent.id)).all()) == old_ids
    malformed, _ = upload(tenant, "zeek_json", json.dumps(base) + "\n{broken")
    assert malformed["status"] == "failed" and counts(malformed) == (0, 0, 0)
    empty, empty_samples = upload(tenant, "zeek_json", "\n  \n")
    assert empty["status"] == "completed" and counts(empty) == (0, 0, 0)
    assert empty_samples == []
    with tenant.session() as db:
        assert dict(db.execute(select(SecurityEvent.dedup_key, SecurityEvent.id)).all()) == old_ids


def test_ai05_detection_pg(tenant, tmp_path, monkeypatch):
    assert_runtime(tenant)
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    assert settings.job_runner == "inline"
    ids = {"auth_bruteforce_username", "password_spray", "office_spawns_powershell"}
    # Put only these exact built-in specifications in the synthetic tenant.
    with tenant.session() as db:
        for spec in BUILTIN_RULES:
            if spec["rule_id"] not in ids:
                continue
            rule = DetectionRule(rule_id=spec["rule_id"], title=spec["title"], enabled=True)
            db.add(rule)
            db.flush()
            db.add(DetectionRuleVersion(rule_pk=rule.id, version=1,
                                        severity=spec["severity"], spec=spec))
        db.commit()

    start = datetime(2026, 2, 3, 4, 0, tzinfo=UTC)
    events = []
    expected = {key: set() for key in ids}

    def add(key, seconds, kind, **fields):
        events.append({
            "dedup_key": key,
            "event_time": (start + timedelta(seconds=seconds)).isoformat(),
            "event_type": kind,
            **fields,
        })
        return key

    # Bad scalar containers arrive before positives, so one malformed field cannot abort them.
    for i, malformed in enumerate((["alpha"], {"user": "alpha"}, True, 3.5)):
        for n in range(10):
            add(f"malformed-{i}-{n}", 5 + n, "auth.failure",
                src_ip=f"192.0.2.{40+i}", username=malformed)
    for i in range(10):
        key = add(f"count-{i}", 20 + i, "auth.failure", src_ip="192.0.2.10", username="count-user")
        expected["auth_bruteforce_username"].add(key)
    for i in range(6):
        key = add(f"spray-{i}", 40 + i, "auth.failure", src_ip="192.0.2.20", username=f"spray-{i}")
        expected["password_spray"].add(key)
    for i, malformed in enumerate((["fake-a"], {"id": "fake-b"}, True, 6.5)):
        add(f"spray-bad-{i}", 50 + i, "auth.failure", src_ip="192.0.2.20", username=malformed)
    # Five distinct valid values plus an invalid object must remain below the spray threshold.
    for i in range(5):
        add(f"below-spray-{i}", 65 + i, "auth.failure", src_ip="192.0.2.30", username=f"below-{i}")
    add("below-spray-invalid", 75, "auth.failure", src_ip="192.0.2.30", username={"fake": "sixth"})
    for i in range(10):
        add(f"split-{i}", 295 + i, "auth.failure", src_ip="192.0.2.31", username="split-user")
    for i, name in enumerate((["powershell.exe"], {"image": "powershell.exe"}, "calc.exe")):
        add(f"process-false-{i}", 90+i, "process.start", host_id=f"bad-host-{i}",
            source_name="windows.security", process_name=name, parent_process_name="WINWORD.EXE")
    key = add("process-positive", 97, "process.start", host_id="good-host",
              source_name="windows.security", process_name="C:/Windows/PowerShell.EXE",
              parent_process_name="C:/Office/WinWord.EXE")
    expected["office_spawns_powershell"].add(key)
    # Canonical normalization must preserve row count, invalid ports null (not 1 or 443).
    add("bad-port", 105, "net.conn", src_ip="192.0.2.70", src_port=True, dst_port=443.9)
    add("good-port", 106, "net.conn", src_ip="192.0.2.70", src_port=0, dst_port=65535)
    add("bad-time", 107, "net.conn")
    events[-1]["event_time"] = "0001-01-01T00:00:00+14:00"
    job, quarantine = upload(tenant, "generic_json", json.dumps(events))
    assert job["status"] == "completed", job
    assert counts(job) == (len(events)-1, 0, 1)
    assert [item["row"] for item in quarantine] == [len(events)]
    assert job["stats"]["detections_created"] == 3
    with tenant.session() as db:
        rows = {row.dedup_key: row for row in db.scalars(select(SecurityEvent)).all()}
        assert len(rows) == len(events)-1
        assert (rows["bad-port"].src_port, rows["bad-port"].dst_port) == (None, None)
        assert (rows["good-port"].src_port, rows["good-port"].dst_port) == (0, 65535)
        findings = db.scalars(select(Detection)).all()
        assert len(findings) == 3 and {item.rule_id for item in findings} == ids
        for finding in findings:
            linked = set(db.scalars(select(DetectionEvidence.event_id).where(
                DetectionEvidence.detection_id == finding.id)).all())
            assert linked == {rows[key].id for key in expected[finding.rule_id]}
            assert finding.evidence["count"] == len(expected[finding.rule_id])
