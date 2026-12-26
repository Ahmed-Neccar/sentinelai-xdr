import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from app.api.v1.connectors import ConnectorInput
from app.connectors import cloud
from app.connectors.cloud import poll_cloud_events
from app.connectors.secrets import decrypt_credentials, encrypt_credentials
from app.core.config import settings
from app.models import CloudConnector, SecurityEvent
from app.workers.tasks import poll_cloud_connector_task
from cryptography.exceptions import InvalidTag
from pydantic import ValidationError
from sqlalchemy import select


def test_connector_input_accepts_provider_scoped_minimum_permissions() -> None:
    payload = ConnectorInput.model_validate(
        {
            "name": "AWS audit",
            "provider": "aws_cloudtrail",
            "config": {"region": "eu-central-1"},
            "credentials": {"access_key_id": "AKIAEXAMPLE", "secret_access_key": "private"},
        }
    )
    assert payload.provider == "aws_cloudtrail"


def test_connector_input_rejects_unknown_provider_secrets() -> None:
    with pytest.raises(ValidationError):
        ConnectorInput.model_validate(
            {
                "name": "Entra",
                "provider": "entra_signin",
                "config": {"tenant_id": "tenant", "client_id": "client"},
                "credentials": {"client_secret": "private", "refresh_token": "unneeded"},
            }
        )


def test_cloud_credentials_are_authenticated_and_encrypted() -> None:
    credentials = {"client_secret": "do-not-store-in-cleartext"}
    ciphertext = encrypt_credentials(credentials)
    assert credentials["client_secret"] not in ciphertext
    assert decrypt_credentials(ciphertext) == credentials
    with pytest.raises(InvalidTag):
        decrypt_credentials(ciphertext[:-4] + "AAAA")


def test_azure_activity_poll_uses_read_only_api_and_returns_events(monkeypatch) -> None:
    seen: list[httpx.Request] = []
    real_client = httpx.Client

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "test-token"}, request=request)
        return httpx.Response(
            200,
            json={
                "value": [
                    {
                        "eventTimestamp": "2026-10-23T10:00:00Z",
                        "operationName": "role.write",
                    }
                ]
            },
            request=request,
        )

    monkeypatch.setattr(
        "app.connectors.cloud.httpx.Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(respond), **kwargs),
    )
    events, checkpoint, truncated = poll_cloud_events(
        "azure_activity",
        {
            "tenant_id": "tenant-id",
            "client_id": "client-id",
            "subscription_id": "subscription-id",
        },
        {"client_secret": "secret"},
        datetime(2026, 10, 23, 9, 55, tzinfo=UTC),
        datetime(2026, 10, 23, 10, 5, tzinfo=UTC),
    )
    assert events[0]["operationName"] == "role.write"
    assert checkpoint == datetime(2026, 10, 23, 10, 5, tzinfo=UTC)
    assert not truncated
    assert seen[1].url.host == "management.azure.com"
    assert seen[1].headers["Authorization"] == "Bearer test-token"
    assert seen[1].url.params.get("api-version") == "2015-04-01"


def test_aws_cloudtrail_poll_uses_lookup_events_with_explicit_credentials(monkeypatch) -> None:
    seen: dict[str, Any] = {}

    class FakeCloudTrail:
        def lookup_events(self, **kwargs: Any) -> dict[str, Any]:
            seen["lookup"] = kwargs
            return {
                "Events": [
                    {
                        "CloudTrailEvent": (
                            '{"eventID":"evt-1","eventTime":"2026-10-23T10:00:00Z",'
                            '"eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com"}'
                        )
                    }
                ]
            }

    class FakeSession:
        def __init__(self, **kwargs: Any) -> None:
            seen["credentials"] = kwargs

        def client(self, service: str, config: Any) -> FakeCloudTrail:
            seen["service"] = service
            return FakeCloudTrail()

    monkeypatch.setattr(cloud.boto3, "Session", FakeSession)
    events, checkpoint, truncated = poll_cloud_events(
        "aws_cloudtrail",
        {"region": "eu-central-1"},
        {"access_key_id": "access", "secret_access_key": "secret"},
        datetime(2026, 10, 23, 9, 55, tzinfo=UTC),
        datetime(2026, 10, 23, 10, 5, tzinfo=UTC),
    )
    assert events[0]["eventID"] == "evt-1"
    assert checkpoint == datetime(2026, 10, 23, 10, 5, tzinfo=UTC)
    assert not truncated
    assert seen["service"] == "cloudtrail"
    assert seen["credentials"]["aws_access_key_id"] == "access"
    assert seen["credentials"]["aws_secret_access_key"] == "secret"  # noqa: S105
    assert "StartTime" in seen["lookup"] and "EndTime" in seen["lookup"]


def test_pagination_cannot_redirect_to_an_untrusted_host(monkeypatch) -> None:
    real_client = httpx.Client

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "test-token"}, request=request)
        return httpx.Response(
            200,
            json={"value": [], "@odata.nextLink": "https://attacker.example/collect"},
            request=request,
        )

    monkeypatch.setattr(
        "app.connectors.cloud.httpx.Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(respond), **kwargs),
    )
    from app.connectors.cloud import CloudPollError

    with pytest.raises(CloudPollError, match="unexpected pagination host"):
        poll_cloud_events(
            "entra_signin",
            {"tenant_id": "tenant", "client_id": "client"},
            {"client_secret": "secret"},
            datetime(2026, 10, 23, 9, 55, tzinfo=UTC),
            datetime(2026, 10, 23, 10, 5, tzinfo=UTC),
        )


@pytest.mark.parametrize("provider", ["aws_cloudtrail", "azure_activity", "entra_signin"])
def test_worker_fixed_window_resume(provider, tenant, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(cloud, "PAGE_LIMIT", 1)
    config = {"tenant_id": str(uuid4()), "client_id": str(uuid4())}
    credentials = {"client_secret": "synthetic-only"}
    if provider == "azure_activity":
        config["subscription_id"] = str(uuid4())
    if provider == "aws_cloudtrail":
        config = {"region": "eu-central-1"}
        credentials = {"access_key_id": "synthetic", "secret_access_key": "synthetic-only"}
    stamp = datetime.now(UTC).isoformat()
    seen = []
    fail = False

    def event(identity):
        if provider == "aws_cloudtrail":
            return {
                "eventTime": stamp,
                "eventID": identity,
                "eventName": "ConsoleLogin",
                "eventSource": "signin.amazonaws.com",
            }
        if provider == "azure_activity":
            return {"eventTimestamp": stamp, "eventDataId": identity, "operationName": "read"}
        return {
            "createdDateTime": stamp,
            "id": identity,
            "userPrincipalName": "lab@example.test",
            "status": {"errorCode": 0},
        }

    class Trail:
        def lookup_events(self, **kwargs):
            seen.append(kwargs)
            if "NextToken" in kwargs:
                assert kwargs == {**seen[0], "NextToken": "synthetic-page"}
                if fail:
                    raise cloud.CloudPollError("Synthetic failure")
                rows = [event("one"), event("two")]
                extra = {}
            else:
                rows, extra = [event("one")], {"NextToken": "synthetic-page"}
            return {"Events": [{"CloudTrailEvent": json.dumps(row)} for row in rows], **extra}

    class Session:
        def __init__(self, **kwargs):
            pass

        def client(self, service, config):
            assert service == "cloudtrail"
            return Trail()

    real_client = httpx.Client
    host = "management.azure.com" if provider == "azure_activity" else "graph.microsoft.com"
    next_link = f"https://{host}/synthetic/next?page=2"

    def respond(request):
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "synthetic"})
        assert request.method == "GET" and request.url.host == host
        assert request.headers["Authorization"] == "Bearer synthetic"
        seen.append(str(request.url))
        if str(request.url) == next_link:
            if fail:
                return httpx.Response(403, json={"error": "private-test-material"})
            return httpx.Response(200, json={"value": [event("one"), event("two")]})
        assert "$filter" in request.url.params and " le " in request.url.params["$filter"]
        return httpx.Response(200, json={"value": [event("one")], "nextLink": next_link})

    monkeypatch.setattr(cloud.boto3, "Session", Session)
    monkeypatch.setattr(
        cloud.httpx,
        "Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(respond), **kwargs),
    )
    response = tenant.client.post(
        "/api/v1/cloud-connectors",
        headers=tenant.headers["administrator"],
        json={
            "name": "Synthetic resume",
            "provider": provider,
            "config": config,
            "credentials": credentials,
        },
    )
    assert response.status_code == 201, response.text
    connector_id = response.json()["id"]

    def poll():
        return poll_cloud_connector_task.run(connector_id, str(tenant.organization_id))

    def cursor():
        with tenant.session() as db:
            return db.get(CloudConnector, UUID(connector_id)).cursor

    assert poll() == {"status": "partial", "events": 1}
    saved = cursor()
    assert saved["continuation"]["provider"] == provider
    assert saved["continuation"]["token"] == (
        "synthetic-page" if provider == "aws_cloudtrail" else next_link
    )
    fail = True
    with pytest.raises(cloud.CloudPollError):
        poll()
    assert cursor() == saved
    fail = False
    assert poll() == {"status": "healthy", "events": 1}
    assert cursor() == {"since": saved["continuation"]["end"]}
    with tenant.session() as db:
        events = db.scalars(select(SecurityEvent)).all()
        assert len(events) == len({row.dedup_key for row in events}) == 2
    assert len(seen) == 3
