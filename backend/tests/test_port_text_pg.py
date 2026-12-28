"""AI-02 #186: uploaded port text and detection evidence on disposable PostgreSQL."""

import csv
import io
import json
from uuid import UUID

from app.core.config import settings
from app.models import (
    Detection,
    DetectionEvidence,
    DetectionRule,
    DetectionRuleVersion,
    SecurityEvent,
)
from sqlalchemy import select, text
from tests.test_port_text_normalization import (
    ADAPTERS_TO_TEST,
    PORT_RULE,
    adapter_name,
    fixture,
)

BAD = ("1_2", "１２", "١٢", "1２", "1e2", "1 2", "1,2")


def _case(adapter, index):
    records = []
    expected = {}
    evidence = set()

    def add(value, wanted, marker, src):
        records.append(fixture(adapter, value, marker, src))
        expected[marker] = wanted

    # Each negative group has eleven valid distinct ports plus one bad spelling.
    for group, last in enumerate((*BAD, " 65535 ")):
        src = f"192.0.2.{index * 12 + group + 1}"
        for number in range(1000, 1011):
            key = f"{adapter}-{group}-{number}"
            add(str(number), number, key, src)
            if group == len(BAD):
                evidence.add(key)
        key = f"{adapter}-{group}-last"
        add(last, 65535 if group == len(BAD) else None, key, src)
        if group == len(BAD):
            evidence.add(key)

    controls = [
        ("0", 0), ("65535", 65535), ("00012", 12), ("+12", 12), ("-0", 0),
        ("\u00a012\u00a0", 12), ("65536", None), ("-1", None), ("12.0", None),
        ("0xC", None), ("", None),
    ]
    if adapter != "generic_csv":
        controls.extend([(0, 0), (65535, 65535), (True, None), (False, None),
                         (12.0, None), (12.9, None), (None, None), ([], None), ({}, None)])
    for n, (value, wanted) in enumerate(controls):
        add(value, wanted, f"{adapter}-control-{n}", f"198.51.100.{index + 1}")
    return records, expected, evidence


def _upload(tenant, adapter, rows):
    if adapter == "generic_csv":
        stream = io.StringIO()
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
        name, content, mime = "ports.csv", stream.getvalue(), "text/csv"
    else:
        name, content, mime = "ports.json", json.dumps(rows), "application/json"
    headers = tenant.headers["administrator"]
    response = tenant.client.post(
        "/api/v1/ingest/upload",
        headers=headers,
        data={"adapter": adapter_name(adapter)},
        files={"file": (name, content.encode(), mime)},
    )
    assert response.status_code == 202
    job_id = response.json()["id"]
    job = tenant.client.get(f"/api/v1/ingest/jobs/{job_id}", headers=headers).json()
    quarantine = tenant.client.get(f"/api/v1/ingest/jobs/{job_id}/quarantine", headers=headers)
    assert quarantine.status_code == 200
    assert job["status"] == "completed"
    assert tuple(job["stats"][key] for key in ("accepted", "duplicates", "quarantined")) == (
        len(rows), 0, 0,
    )
    assert quarantine.json()["items"] == []
    return UUID(job_id), job["stats"]["detections_created"]


def _register_rule(tenant):
    with tenant.session() as db:
        assert int(db.scalar(text("SELECT current_setting('server_version_num')"))) >= 160000
        assert db.scalar(text(
            "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user"
        )) is False
        rule = DetectionRule(rule_id=PORT_RULE["rule_id"], title=PORT_RULE["title"], enabled=True)
        db.add(rule)
        db.flush()
        db.add(DetectionRuleVersion(rule_pk=rule.id, version=1,
                                    severity=PORT_RULE["severity"], spec=PORT_RULE))
        db.commit()


def test_port_text_pg_persists_null_without_false_detection(tenant, other_tenant, tmp_path,
                                                        monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    assert settings.job_runner == "inline"
    observations = []
    for org in (tenant, other_tenant):
        _register_rule(org)
        all_expected = {}
        expected_jobs = {}
        exact_evidence = []
        job_findings = []
        for index, adapter in enumerate(ADAPTERS_TO_TEST):
            records, expected, evidence = _case(adapter, index)
            job_id, detections = _upload(org, adapter, records)
            job_findings.append(detections)
            exact_evidence.append(evidence)
            all_expected.update(expected)
            expected_jobs.update(dict.fromkeys(expected, job_id))

        with org.session() as db:
            events = db.scalars(select(SecurityEvent)).all()
            rows = {row.raw_payload["synthetic_id"]: row for row in events}
            assert len(rows) == len(events) == len(all_expected)
            assert set(rows) == set(all_expected)
            assert all(row.organization_id == org.organization_id for row in events)
            assert all(row.ingestion_job_id == expected_jobs[key] for key, row in rows.items())
            expected_ports = {key: (port, port) for key, port in all_expected.items()}
            actual_ports = {key: (row.src_port, row.dst_port) for key, row in rows.items()}
            findings = db.scalars(select(Detection)).all()
            assert all(f.rule_id == PORT_RULE["rule_id"] for f in findings)
            linked = [
                set(db.scalars(select(DetectionEvidence.event_id).where(
                    DetectionEvidence.detection_id == f.id
                )).all())
                for f in findings
            ]
            expected_links = [{rows[key].id for key in group} for group in exact_evidence]
            port_mismatches = [key for key in actual_ports
                               if actual_ports[key] != expected_ports[key]]
            print(
                "AI02 ports PG:",
                f"rows={len(rows)} jobs={job_findings} findings={len(findings)}",
                f"wrong_ports={len(port_mismatches)}",
                f"false_thresholds={len(findings) - len(exact_evidence)}",
            )
            observations.append((
                actual_ports, expected_ports, job_findings, linked, expected_links,
                {row.id for row in events}, [f.evidence["unique_dst_ports"] for f in findings],
            ))
    # Same offline records/keys in independent tenants must produce different physical rows.
    assert observations[0][5].isdisjoint(observations[1][5])
    with other_tenant.session() as db:
        assert db.get(SecurityEvent, next(iter(observations[0][5]))) is None
    for actual, expected, counters, links, wanted, _, counts in observations:
        assert actual == expected
        assert counters == [1] * len(ADAPTERS_TO_TEST)
        assert {frozenset(group) for group in links} == {frozenset(group) for group in wanted}
        assert counts == [12] * len(ADAPTERS_TO_TEST)
