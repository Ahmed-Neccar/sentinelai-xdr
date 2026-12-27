"""AI-05: offline signed replay, committed PostgreSQL rows, lost and partial ACKs."""
import importlib
import importlib.util
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from uuid import UUID, uuid4

import httpx
from app.models import IngestionJob, SecurityEvent, SensorRegistration
from sqlalchemy import select, text


def load_sensor(monkeypatch, tmp_path):
    # CI installs scapy after the backend suite. Import-only shim; no capture is invoked.
    with monkeypatch.context() as m:
        m.syspath_prepend(str(Path(__file__).resolve().parents[2] / "sensor"))
        if importlib.util.find_spec("scapy") is None:
            package = ModuleType("scapy")
            api = ModuleType("scapy.all")
            for name in ("AsyncSniffer", "IP", "IPv6", "TCP", "UDP", "conf", "get_if_list"):
                setattr(api, name, None)
            m.setitem(sys.modules, "scapy", package)
            m.setitem(sys.modules, "scapy.all", api)
        sensor = importlib.import_module("live_sensor")
    # Use actual persisted key and counter, but ONLY under pytest's temp directory.
    monkeypatch.setattr(sensor, "__file__", str(tmp_path / "isolated-sensor.py"))
    return sensor


def test_ai05_signed_post_commit_replay(tenant, tmp_path, monkeypatch):
    sensor = load_sensor(monkeypatch, tmp_path)
    prefix = "ai05-" + uuid4().hex
    endpoint = "/api/v1/ingest/live"
    with tenant.session() as db:
        runtime = db.execute(text(
            "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles "
            "WHERE rolname = current_user"
        )).one()
        assert tuple(runtime) == ("sentinel_runtime", False, False)
    enrollment = tenant.client.post(
        endpoint + "/sensors/enrollment",
        headers=tenant.headers["administrator"],
        json={"name": prefix},
    )
    assert enrollment.status_code == 201, enrollment.text
    credentials = enrollment.json()
    login = tenant.client.post(
        "/api/v1/auth/login",
        json={"organization_slug": tenant.slug, "email": credentials["email"],
              "password": credentials["password"]},
    )
    assert login.status_code == 200, login.status_code
    token = login.json()["access_token"]
    sensor_id = str(uuid4())
    _, public = sensor.get_or_create_sensor_key()
    source = {"source_name": prefix, "sensor_id": sensor_id,
              "sensor_public_key": public, "sensor_version": "0.4.0"}
    records = [
        {"dedup_key": prefix + suffix, "event_time": datetime.now(UTC).isoformat(),
         "event_type": "net.conn", "host_id": "synthetic-host", "message": suffix}
        for suffix in ("-alpha", "-beta", "-gamma")
    ]
    invalid = {**records[0], "dedup_key": prefix + "-invalid", "event_time": "invalid"}
    batch = [records[0], records[1], invalid, records[2], records[0]]
    expected_keys = {record["dedup_key"] for record in records}
    spool = tmp_path / "spool"
    saved = sensor.spool_events(spool, batch)
    raw_bytes = saved.read_bytes()
    observed = []
    counters = []
    mode = ["lose"]

    def bridge(request):
        # Entire HTTP exchange stays in the TestClient (ASGI), no socket/remote host.
        assert request.url.host == "testserver"
        counters.append(int(request.headers["x-sentinel-counter"]))
        reply = tenant.client.request(request.method, request.url.path,
                                      headers=dict(request.headers), content=request.content)
        if request.url.path.endswith("/events"):
            assert reply.status_code == 202, reply.text
            data = reply.json()
            observed.append((request.url.path, json.loads(request.content)["events"],
                             tuple(data[k] for k in ("accepted", "duplicates", "quarantined"))))
            if mode[0] == "lose":
                raise httpx.ReadTimeout("AI05 response lost AFTER API commit", request=request)
            if mode[0] == "partial":
                return httpx.Response(202, json={**data, "duplicates": data["duplicates"] - 1})
        return httpx.Response(reply.status_code, content=reply.content, headers=reply.headers)

    def make_api():
        api = sensor.ApiClient.__new__(sensor.ApiClient)
        api.base_url = "http://testserver"
        api.session = httpx.Client(transport=httpx.MockTransport(bridge))
        api.access_token = token
        api.sensor_id = sensor_id
        api.private_key, reloaded_public = sensor.get_or_create_sensor_key()
        assert reloaded_public == public
        return api

    def rows():
        with tenant.session() as db:
            values = db.execute(select(SecurityEvent.dedup_key, SecurityEvent.id,
                                       SecurityEvent.ingestion_job_id)).all()
            assert len(values) == len({row[0] for row in values})
            return {row[0]: (row[1], row[2]) for row in values}

    old = make_api()
    with old.session:
        job1 = old.post(endpoint + "/start", source)["id"]
        assert sensor.replay_spool(old, job1, spool, 3) == 0
        assert saved.read_bytes() == raw_bytes
        committed = rows()
        assert set(committed) == {records[0]["dedup_key"], records[1]["dedup_key"]}
        assert all(value[1] == UUID(job1) for value in committed.values())
        assert old.post(f"{endpoint}/{job1}/finish", {})["status"] == "completed"

    # New API client, same persisted signing key/counter, new ingestion job.
    mode[0] = "partial"
    new = make_api()
    with new.session:
        job2 = new.post(endpoint + "/start", source)["id"]
        assert job2 != job1
        assert sensor.replay_spool(new, job2, spool, 3) == 0
        assert saved.read_bytes() == raw_bytes
        assert rows() == committed
        mode[0] = "complete"
        assert sensor.replay_spool(new, job2, spool, 3) == 5
        assert not saved.exists()
        assert not list(spool.glob("unsent-*.json"))
        assert new.post(f"{endpoint}/{job2}/finish", {})["status"] == "completed"

    final = rows()
    assert len(final) == 3 and set(final) == expected_keys
    assert {k: final[k] for k in committed} == committed  # exact DB primary keys unchanged
    assert final[records[2]["dedup_key"]][1] == UUID(job2)
    assert observed == [
        (f"{endpoint}/{job1}/events", batch[:3], (2, 0, 1)),
        (f"{endpoint}/{job2}/events", batch[:3], (0, 2, 1)),
        (f"{endpoint}/{job2}/events", batch[:3], (0, 2, 1)),
        (f"{endpoint}/{job2}/events", batch[3:], (1, 1, 0)),
    ]
    assert counters == list(range(1, 9))
    with tenant.session() as db:
        first = db.get(IngestionJob, UUID(job1))
        second = db.get(IngestionJob, UUID(job2))
        registration = db.scalar(select(SensorRegistration).where(
            SensorRegistration.sensor_id == UUID(sensor_id)
        ))
        assert registration.last_request_counter == counters[-1]
        assert first.status == second.status == "completed"
        for job, counts in ((first, (2, 0, 1)), (second, (1, 5, 2))):
            assert tuple(job.stats[k] for k in ("accepted", "duplicates", "quarantined")) == counts
            assert len(job.stats["quarantine_samples"]) == counts[2]
            assert all("timestamp" in sample["error"] for sample in job.stats["quarantine_samples"])
