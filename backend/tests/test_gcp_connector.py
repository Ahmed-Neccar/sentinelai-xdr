"""GCP uses fixed read-only endpoints and commits continuation only after ingestion."""

import json
from datetime import UTC, datetime
from urllib.parse import parse_qs
from uuid import UUID

import httpx
import jwt
import pytest
from app.connectors import google_logging
from app.connectors.cloud import CloudPollError
from app.core.config import settings
from app.ingestion.parsers import RowError, normalize_gcp_audit, validate_normalized_event
from app.models import CloudConnector, SecurityEvent
from app.workers.tasks import poll_cloud_connector_task
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select

URL = "/api/v1/cloud-connectors"
CONFIG = {
    "project_id": "synthetic-lab",
    "client_email": "read@synthetic-lab.iam.gserviceaccount.com",
}


def entry(identity, stamp):
    return {
        "timestamp": stamp,
        "insertId": identity,
        "logName": "projects/synthetic-lab/logs/cloudaudit.googleapis.com%2Factivity",
        "protoPayload": {
            "methodName": "example.read",
            "serviceName": "example.googleapis.com",
            "authenticationInfo": {"principalEmail": "user@example.test"},
            "request": {"password": "private-test-material"},
            "status": {"code": 7},
        },
    }


def test_normalization_and_dedup():
    sample = entry("one", "2026-12-01T00:00:00Z")
    result = normalize_gcp_audit(sample, 1)
    validate_normalized_event(result, 1)
    assert result["event_type"] == "cloud.gcp.audit"
    assert result["attributes"]["actor"] == "user@example.test"
    assert result["attributes"]["outcome"] == "failure"
    assert "private-test-material" not in str(result)
    assert result["dedup_key"] == normalize_gcp_audit(sample, 2)["dedup_key"]
    other = {**sample, "logName": "projects/other/logs/test"}
    assert result["dedup_key"] != normalize_gcp_audit(other, 1)["dedup_key"]
    with pytest.raises(RowError):
        normalize_gcp_audit({**sample, "insertId": ""}, 1)


def test_connection_resume_and_tenant_boundary(tenant, other_tenant, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(google_logging, "PAGE_LIMIT", 1)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    payload = {
        "name": "GCP lab",
        "provider": "gcp_audit",
        "config": CONFIG,
        "credentials": {"private_key": private},
    }
    client = tenant.client
    admin = tenant.headers["administrator"]
    bad = {**payload, "config": {**CONFIG, "project_id": 'invalid" OR true'}}
    assert client.post(URL, headers=admin, json=bad).status_code == 422
    created = client.post(URL, headers=admin, json=payload)
    assert created.status_code == 201 and private not in created.text
    connector_id = created.json()["id"]
    assert (
        client.get(
            f"{URL}/{connector_id}/health", headers=other_tenant.headers["administrator"]
        ).status_code
        == 404
    )
    assert (
        client.post(f"{URL}/{connector_id}/poll", headers=tenant.headers["analyst"]).status_code
        == 403
    )

    timestamp = datetime.now(UTC).isoformat()
    first_query = {}
    fail = False
    real_client = httpx.Client
    calls = []

    def respond(req):
        calls.append(req.url.host)
        if req.url.host == "oauth2.googleapis.com":
            form = parse_qs(req.content.decode())
            claims = jwt.decode(
                form["assertion"][0],
                key.public_key(),
                algorithms=["RS256"],
                audience=google_logging.TOKEN_URL,
            )
            assert claims["scope"] == google_logging.SCOPE
            assert claims["iss"] == CONFIG["client_email"]
            return httpx.Response(200, json={"access_token": "synthetic"})
        assert str(req.url) == google_logging.ENTRIES_URL
        assert req.method == "POST" and req.headers["Authorization"] == "Bearer synthetic"
        query = json.loads(req.content)
        assert query["resourceNames"] == ["projects/synthetic-lab"]
        assert "cloudaudit.googleapis.com/activity" in query["filter"]
        if not query.get("pageToken"):
            first_query.update(query)
            return httpx.Response(
                200,
                json={
                    "entries": [entry("one", timestamp)],
                    "nextPageToken": "page-two",
                },
            )
        assert query == {**first_query, "pageToken": "page-two"}
        if fail:
            return httpx.Response(403, json={"error": "private-test-material"})
        return httpx.Response(
            200,
            json={
                "entries": [
                    entry("one", timestamp),
                    entry("two", timestamp),
                ]
            },
        )

    monkeypatch.setattr(
        google_logging.httpx,
        "Client",
        lambda **kw: real_client(transport=httpx.MockTransport(respond), **kw),
    )

    def poll():
        return poll_cloud_connector_task.run(connector_id, str(tenant.organization_id))

    def cursor():
        with tenant.session() as db:
            return db.get(CloudConnector, UUID(connector_id)).cursor

    assert poll() == {"status": "partial", "events": 1}
    checkpoint = cursor()
    assert checkpoint["continuation"]["token"] == "page-two"  # noqa: S105 - synthetic page cursor
    fail = True
    with pytest.raises(CloudPollError):
        poll()
    assert cursor() == checkpoint
    health = client.get(f"{URL}/{connector_id}/health", headers=admin).json()
    assert health["status"] == "error" and health["error"]
    assert "private-test-material" not in str(health)
    fail = False
    assert poll() == {"status": "healthy", "events": 1}
    assert "continuation" not in cursor()
    with tenant.session() as db:
        events = db.scalars(select(SecurityEvent)).all()
        assert len(events) == 2 and len({e.dedup_key for e in events}) == 2
        assert all(e.event_type == "cloud.gcp.audit" for e in events)
    with other_tenant.session() as db:
        assert not db.scalars(select(SecurityEvent)).all()
    for file in tmp_path.rglob("*.json"):
        assert "private-test-material" not in file.read_text()
    assert set(calls) == {"oauth2.googleapis.com", "logging.googleapis.com"}
    previous_calls, previous_cursor = list(calls), cursor()
    with tenant.session() as db:
        db.get(CloudConnector, UUID(connector_id)).status = "queued"
        db.commit()
    monkeypatch.setenv("SENTINEL_LICENSE_PUBLIC_KEY", "synthetic-inactive-license")
    assert poll() == {"status": "license_required", "events": 0}
    assert calls == previous_calls and cursor() == previous_cursor
    with tenant.session() as db:
        assert db.get(CloudConnector, UUID(connector_id)).status == "idle"
