"""Test-only #266 acceptance against the migrated disposable PostgreSQL fixture.

The transport drops the first response *after* the real signed ASGI request commits.
The actual sensor filesystem, signing, counter, posting and replay code is exercised;
packet capture is deliberately unavailable. No external traffic or device operations.
"""

import importlib.util
import json
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from unittest.mock import patch
from uuid import UUID

import httpx
from app.models import IngestionJob, SecurityEvent, SensorRegistration
from sqlalchemy import select, text
from tests.test_response_workflow_api import _role

ROOT = Path(__file__).resolve().parents[2]
LIVE = "/api/v1/ingest/live"


def _load_offline_sensor(path, monkeypatch):
    """Load the exact copied source with runtime files confined to tmp_path."""
    monkeypatch.syspath_prepend(str(ROOT / "sensor"))
    capture = ModuleType("scapy.all")

    def unavailable(*args, **kwargs):
        raise AssertionError("No packet capture permitted in this fixture")

    for name in ("AsyncSniffer", "IP", "IPv6", "TCP", "UDP", "conf", "get_if_list"):
        setattr(capture, name, unavailable)
    spec = importlib.util.spec_from_file_location("offline_ack_sensor", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"scapy": ModuleType("scapy"), "scapy.all": capture}):
        spec.loader.exec_module(module)
    return module


def _synthetic_account(tenant):
    with tenant.session() as db:
        _role(db, "ingestion_service")
        db.commit()
    response = tenant.client.post(
        LIVE + "/sensors/enrollment",
        headers=tenant.headers["administrator"],
        json={"name": "Offline ACK fixture"},
    )
    assert response.status_code == 201, response.text
    return response.json()


def _new_client(sensor, tenant, account, handler):
    # Use the real account/login endpoint, then inject only the in-process transport.
    response = tenant.client.post("/api/v1/auth/login", json={
        "organization_slug": tenant.slug,
        "email": account["email"],
        "password": account["password"],
    })
    assert response.status_code == 200, response.text
    api = sensor.ApiClient.__new__(sensor.ApiClient)
    api.base_url = "http://testserver"
    api.sensor_id = sensor.get_or_create_sensor_id()
    api.private_key, api.public_key = sensor.get_or_create_sensor_key()
    api._email, api._password = account["email"], account["password"]
    api.access_token = response.json()["access_token"]
    api.session = httpx.Client(transport=httpx.MockTransport(handler))
    return api


def _start(api):
    return api.post(LIVE + "/start", {
        "source_name": f"offline-ack-{api.sensor_id}",
        "sensor_id": api.sensor_id,
        "sensor_public_key": api.public_key,
        "host_name": "SYNTHETIC-ACK-LAB",
        "sensor_version": "test",
        "capabilities": [],
    })["id"]


def _counts(stats):
    return tuple(stats[field] for field in ("accepted", "duplicates", "quarantined"))


def _rows(tenant):
    with tenant.session() as db:
        # Prove the backend session is a real PostgreSQL runtime without RLS bypass.
        assert int(db.scalar(text("SELECT current_setting('server_version_num')"))) >= 160000
        assert db.scalar(text(
            "SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user"
        )) is False
        rows = db.scalars(select(SecurityEvent)).all()
        assert len(rows) == len({row.dedup_key for row in rows})
        return {row.dedup_key: str(row.id) for row in rows}


def test_signed_offline_replay_lost_ack_postgresql(tenant, tmp_path, monkeypatch):
    offline_dir = tmp_path / "offline-sensor"
    offline_dir.mkdir()
    source = offline_dir / "live_sensor.py"
    shutil.copyfile(ROOT / "sensor" / "live_sensor.py", source)
    spool = offline_dir / "spool"
    account = _synthetic_account(tenant)
    received = []
    acks = []

    def forwarding(request):
        # TestClient is an in-process ASGI call. Never route to an external server.
        reply = tenant.client.request(
            request.method, request.url.path,
            content=request.content, headers=dict(request.headers),
        )
        if request.url.path.endswith("/events"):
            assert reply.status_code == 202, reply.text
            received.append(json.loads(request.content)["events"])
            acks.append(_counts(reply.json()))
            if len(acks) == 1:
                # The real backend already committed; only its response is lost.
                raise httpx.ReadTimeout("Synthetic post-commit ACK loss", request=request)
        return reply

    stamp = datetime.now(UTC).isoformat()
    valid = [dict(event_time=stamp, event_type="net.conn", src_ip="192.0.2.10",
                  dst_ip="192.0.2.11", dst_port=443, dedup_key=f"ack-{key}")
             for key in ("a", "b", "c")]
    bad = dict(valid[0], src_ip="invalid-synthetic-ip", dedup_key="ack-bad")
    records = [*valid, bad]
    sensor = _load_offline_sensor(source, monkeypatch)
    saved = sensor.spool_events(spool, records)
    original = saved.read_bytes()
    old = _new_client(sensor, tenant, account, forwarding)
    with old.session:
        old_job = _start(old)
        assert sensor.replay_spool(old, old_job, spool, 2) == 0
        assert saved.read_bytes() == original
        assert acks == [(2, 0, 0)]
        first_rows = _rows(tenant)
        assert set(first_rows) == {"ack-a", "ack-b"}
        # Close the old live session using the real signed endpoint; keep spool on disk.
        old.post(f"{LIVE}/{old_job}/finish", {})

    # Fresh sensor module/client, same tmp_path persisted identity, key and counter.
    restarted = _load_offline_sensor(source, monkeypatch)
    new = _new_client(restarted, tenant, account, forwarding)
    assert new.sensor_id == old.sensor_id and new.public_key == old.public_key
    with new.session:
        new_job = _start(new)
        assert new_job != old_job
        assert restarted.replay_spool(new, new_job, spool, 2) == 4
        assert not saved.exists()
        assert not list(spool.glob("unsent-*.json"))
        new.post(f"{LIVE}/{new_job}/finish", {})

    assert received == [valid[:2], valid[:2], records[2:]]
    assert acks == [(2, 0, 0), (0, 2, 0), (1, 0, 1)]
    assert [sum(ack) for ack in acks] == [2, 2, 2]
    final_rows = _rows(tenant)
    assert set(final_rows) == {"ack-a", "ack-b", "ack-c"}
    assert all(final_rows[key] == value for key, value in first_rows.items())
    assert "ack-bad" not in final_rows
    with tenant.session() as db:
        first = db.get(IngestionJob, UUID(old_job))
        second = db.get(IngestionJob, UUID(new_job))
        assert first.status == second.status == "completed"
        assert first.data_source_id == second.data_source_id
        assert _counts(first.stats) == (2, 0, 0)
        assert _counts(second.stats) == (1, 2, 1)
        assert second.stats["quarantine_samples"] == [{"row": 2, "error": "Invalid src_ip"}]
        registration = db.get(SensorRegistration, UUID(new.sensor_id))
        assert registration.public_key == new.public_key
        assert registration.last_request_counter == 7
    assert sum(sum(ack) for ack in acks) == 6
