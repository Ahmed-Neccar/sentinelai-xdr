"""Synthetic acceptance checks against a migrated, isolated PostgreSQL database."""

import json
import re
from pathlib import Path
from uuid import UUID

from app.core.bootstrap import seed_rules
from app.core.config import settings
from app.models import AuditLog, CaseDetection, DetectionEvidence, SecurityEvent
from sqlalchemy import select

ROOT = Path(__file__).resolve().parents[2]


def test_upload_through_simulated_decision(tenant, other_tenant, tmp_path, monkeypatch):
    from test_response_workflow_api import _propose_simulation

    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.delenv("SENTINEL_AUTO_CASES", raising=False)
    with tenant.session() as db:
        seed_rules(db)
        db.commit()
    fixture = (ROOT / "docs/pilot/fixtures.md").read_text(encoding="utf8")
    (sample,) = re.findall(r"```json\s+(.*?)```", fixture, re.S)
    client = tenant.client
    analyst = tenant.headers["analyst"]
    admin = tenant.headers["administrator"]
    response = client.post("/api/v1/ingest/upload", headers=analyst,
                           files={"file": ("qa.json", sample, "application/json")})
    assert response.status_code == 202
    job = response.json()["id"]
    with tenant.session() as db:
        link = db.scalars(select(CaseDetection)).one()
        case, alert = str(link.case_id), str(link.detection_id)
        rows = db.execute(
            select(SecurityEvent.id, SecurityEvent.dedup_key, SecurityEvent.ingestion_job_id)
            .join(DetectionEvidence, DetectionEvidence.event_id == SecurityEvent.id)
            .where(DetectionEvidence.detection_id == link.detection_id)
        ).all()
        assert len(rows) == 8
        assert {r.dedup_key for r in rows} == {f"pilot26-{i}" for i in range(3, 11)}
        assert {r.ingestion_job_id for r in rows} == {UUID(job)}
    for actor, expected in [(analyst, 200), (other_tenant.headers["analyst"], 404)]:
        answer = client.post("/api/v1/event-search/natural", headers=actor,
                             json={"question": f"explain alert {alert}"})
        assert answer.status_code == expected
        if expected == 200:
            assert set(answer.json()["source_ids"]) == {str(r.id) for r in rows}
            assert answer.json()["execution"] == "disabled"
            assert "synthetic-marker" not in answer.text
    review = client.patch(f"/api/v1/cases/{case}", headers=analyst,
                          json={"status": "investigating"})
    assert review.json()["status"] == "investigating"
    url, proposal = _propose_simulation(tenant, case, "analyst")
    assert client.post(url + "/simulate", headers=admin).status_code == 409
    assert client.post(url + "/approve", headers=analyst).status_code == 403
    assert client.post(url + "/approve", headers=admin).status_code == 200
    assert client.post(url + "/simulate", headers=admin).json()["status"] == "simulated"
    integrity = client.get("/api/v1/audit-logs/integrity", headers=tenant.headers["auditor"])
    assert integrity.json()["ok"] is True
    with tenant.session() as db:
        decision = db.scalars(select(AuditLog).where(
            AuditLog.action == "response.simulation.recorded",
            AuditLog.target_id == proposal["id"])).one()
        assert decision.details["case_id"] == case
        assert decision.details["execution"] == "none; audit record only"
        upload = db.scalars(select(AuditLog).where(AuditLog.action == "ingest.upload")).one()
        assert upload.target_id == job


def test_replay_after_lost_ack(tenant, other_tenant, tmp_path, monkeypatch):
    import pytest

    pytest.importorskip("scapy.all", reason="Install sensor requirements for C4-05")
    monkeypatch.syspath_prepend(str(ROOT / "sensor"))
    from live_sensor import replay_spool, spool_events

    client = tenant.client
    headers = tenant.headers["administrator"]

    def start():
        result = client.post("/api/v1/ingest/live/start", headers=headers,
                             json={"source_name": "offline-lab"})
        assert result.status_code == 201
        return result.json()["id"]

    events = [dict(event_time="2026-01-15T12:00:00Z", event_type="network.connection",
                   src_ip="192.0.2.11", dst_ip="198.51.100.7", dedup_key=f"lab-{i}")
              for i in range(7)]
    first = start()
    path = spool_events(tmp_path, events)
    replies = []

    class Transport:
        def post(self, url, payload):
            result = client.post(url, json=payload, headers=headers)
            assert result.status_code == 202
            data = result.json()
            replies.append((data["accepted"], data["duplicates"], data["quarantined"]))
            if len(replies) == 2:
                raise RuntimeError("ack lost after commit")
            return data

    assert replay_spool(Transport(), first, tmp_path, 3) == 3
    assert json.loads(path.read_text(encoding="utf8")) == events
    # A concurrent restart is denied. Model an expired heartbeat without sleeping.
    conflict = client.post("/api/v1/ingest/live/start", headers=headers,
                           json={"source_name": "offline-lab"})
    assert conflict.status_code == 409
    with tenant.session() as db:
        from datetime import UTC, datetime, timedelta

        from app.models import IngestionJob

        original = db.get(IngestionJob, UUID(first))
        original.last_heartbeat_at = datetime.now(UTC) - timedelta(minutes=2)
        db.commit()
    second = start()
    assert first != second
    assert replay_spool(Transport(), second, tmp_path, 3) == 7
    assert replay_spool(Transport(), second, tmp_path, 3) == 0
    assert not list(tmp_path.iterdir())
    assert replies == [(3, 0, 0), (3, 0, 0), (0, 3, 0), (0, 3, 0), (1, 0, 0)]
    query = select(SecurityEvent.dedup_key, SecurityEvent.ingestion_job_id)
    with tenant.session() as db:
        rows = db.execute(query).all()
        assert len(rows) == len(events)
        assert dict(rows) == {e["dedup_key"]: UUID(first if i < 6 else second)
                              for i, e in enumerate(events)}
    with other_tenant.session() as db:
        assert not db.execute(query).all()


def test_advice_minimization_and_human_feedback(tenant, other_tenant, monkeypatch):
    from unittest.mock import AsyncMock

    from app.api.v1 import advisor
    from app.models import ResponseSimulation

    model = AsyncMock(return_value={"state": "offline"})
    monkeypatch.setattr(advisor, "generate", model)
    actor = tenant.headers["analyst"]
    client = tenant.client
    marker = "restricted-lab-marker"
    created = client.post("/api/v1/cases", headers=actor, json={"title": marker})
    assert created.status_code == 201
    case = created.json()["id"]
    path = f"/api/v1/cases/{case}/advice"
    assert client.post(path, headers=tenant.headers["auditor"], json={}).status_code == 403
    foreign = other_tenant.headers["analyst"]
    assert client.post(path, headers=foreign, json={}).status_code == 404
    model.assert_not_awaited()
    review = client.post(path, headers=actor, json={"language": "en"})
    assert review.status_code == 200
    assert review.json()["execution"] == "disabled"
    assert marker not in review.text
    basis = review.json()["basis"]
    assert basis["case_id"] == case
    model.assert_awaited_once_with("ollama", basis["status"], basis["severity"], "en", admin=False)
    feedback = {"decision": "accept"}
    assert client.post(path, headers=actor, json=feedback).status_code == 409
    feedback["basis"] = basis
    accepted = client.post(path, headers=actor, json=feedback)
    assert accepted.status_code == 200
    assert accepted.json()["execution"] == "disabled"
    denied = client.post(path, headers=actor, json={"decision": "execute"})
    assert denied.status_code == 403
    assert model.await_count == 1
    with tenant.session() as db:
        logs = db.scalars(select(AuditLog).where(
            AuditLog.target_id == case, AuditLog.action.like("case.advice.%")
        )).all()
        assert sorted(row.details["decision"] for row in logs) == [
            "accept", "blocked", "model", "review"
        ]
        assert all(marker not in str(row.details) for row in logs)
        assert not db.scalars(select(ResponseSimulation)).all()
