"""Bounded, read-only polling for supported cloud activity APIs."""

from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import boto3
import httpx

PAGE_LIMIT = 10
HTTP_TIMEOUT = httpx.Timeout(20.0, connect=5.0)


class CloudPollError(RuntimeError):
    """A provider request failed; messages intentionally exclude response bodies."""


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _request(client: httpx.Client, method: str, url: str, **kwargs: Any) -> httpx.Response:
    for attempt in range(3):
        try:
            response = client.request(method, url, **kwargs)
        except httpx.HTTPError as exc:
            if attempt == 2:
                raise CloudPollError("Provider network request failed") from exc
            continue
        if response.status_code == 429 or 500 <= response.status_code <= 599:
            if attempt == 2:
                raise CloudPollError(
                    f"Provider temporarily unavailable (HTTP {response.status_code})"
                )
            retry_after = response.headers.get("Retry-After", "")
            delay = min(max(int(retry_after), 0), 5) if retry_after.isdigit() else 2**attempt
            import time

            time.sleep(delay)
            continue
        if not response.is_success:
            raise CloudPollError(f"Provider rejected the request (HTTP {response.status_code})")
        return response
    raise CloudPollError("Provider request retries exhausted")


def _oauth_token(
    client: httpx.Client, tenant_id: str, client_id: str, client_secret: str, scope: str
) -> str:
    if not tenant_id or not client_id or not client_secret:
        raise CloudPollError("Cloud connector credentials are incomplete")
    url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    response = _request(
        client,
        "POST",
        url,
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "client_credentials",
            "scope": scope,
        },
        headers={"Accept": "application/json"},
    )
    token = response.json().get("access_token")
    if not isinstance(token, str) or not token:
        raise CloudPollError("Provider authentication returned no access token")
    return token


def _follow_pages(
    client: httpx.Client,
    url: str,
    headers: dict[str, str],
    params: dict[str, str] | None,
    allowed_host: str,
) -> tuple[list[dict[str, Any]], str | None]:
    events: list[dict[str, Any]] = []
    for _ in range(PAGE_LIMIT):
        _page_url(url, allowed_host)
        response = _request(client, "GET", url, headers=headers, params=params)
        params = None
        body = response.json()
        items = body.get("value", [])
        if not isinstance(items, list):
            raise CloudPollError("Provider returned an invalid event page")
        events.extend(item for item in items if isinstance(item, dict))
        next_url = body.get("@odata.nextLink") or body.get("nextLink")
        if not next_url:
            return events, None
        _page_url(next_url, allowed_host)
        if next_url == url:
            raise CloudPollError("Provider repeated its pagination URL")
        url = next_url
    return events, url


def _page_url(url: Any, allowed_host: str) -> None:
    if not isinstance(url, str) or not url or len(url) > 8192:
        raise CloudPollError("Provider returned an invalid pagination URL")
    try:
        parsed_url = urlparse(url)
        valid = (
            parsed_url.scheme == "https"
            and parsed_url.hostname == allowed_host
            and parsed_url.username is None
            and parsed_url.port in (None, 443)
            and not parsed_url.fragment
        )
    except ValueError:
        valid = False
    if not valid:
        raise CloudPollError("Provider returned an unexpected pagination host")


def poll_cloud_events(
    provider: str,
    config: dict[str, Any],
    credentials: dict[str, str],
    since: datetime,
    now: datetime,
) -> tuple[list[dict[str, Any]], datetime, bool]:
    """Compatibility adapter for one bounded poll; workers persist the continuation."""
    events, checkpoint, truncated, _ = poll_cloud_events_resumable(
        provider, config, credentials, since, now
    )
    return events, checkpoint, truncated


def poll_cloud_events_resumable(
    provider: str,
    config: dict[str, Any],
    credentials: dict[str, str],
    since: datetime,
    now: datetime,
    continuation: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], datetime, bool, dict[str, str] | None]:
    """Keep the fixed provider query and next page across bounded worker polls."""
    marker = None
    if continuation:
        try:
            if continuation["provider"] != provider:
                raise ValueError("Different provider")
            since = datetime.fromisoformat(continuation["start"])
            now = datetime.fromisoformat(continuation["end"])
            marker = continuation["token"]
            if not isinstance(marker, str) or not marker or len(marker) > 8192:
                raise ValueError("Invalid token")
        except (KeyError, TypeError, ValueError):
            raise CloudPollError("Invalid provider continuation") from None
    if since.tzinfo is None or now.tzinfo is None or since > now:
        raise CloudPollError("Invalid provider poll window")

    def result(
        events: list[dict[str, Any]], next_marker: str | None
    ) -> tuple[list[dict[str, Any]], datetime, bool, dict[str, str] | None]:
        if not next_marker:
            return events, now, False, None
        return (
            events,
            since,
            True,
            {
                "provider": provider,
                "start": since.isoformat(),
                "end": now.isoformat(),
                "token": next_marker,
            },
        )

    if provider == "aws_cloudtrail":
        from botocore.config import Config as BotoConfig

        if not credentials.get("access_key_id") or not credentials.get("secret_access_key"):
            raise CloudPollError("AWS connector credentials are incomplete")
        session = boto3.Session(
            aws_access_key_id=credentials.get("access_key_id"),
            aws_secret_access_key=credentials.get("secret_access_key"),
            aws_session_token=credentials.get("session_token") or None,
            region_name=config.get("region", "us-east-1"),
        )
        client = session.client(
            "cloudtrail",
            config=BotoConfig(
                retries={"max_attempts": 3, "mode": "standard"}, connect_timeout=5, read_timeout=20
            ),
        )
        events: list[dict[str, Any]] = []
        token = marker
        for _ in range(PAGE_LIMIT):
            result_page = client.lookup_events(
                StartTime=since,
                EndTime=now,
                MaxResults=50,
                **({"NextToken": token} if token else {}),
            )
            for item in result_page.get("Events", []):
                try:
                    raw = item.get("CloudTrailEvent")
                    event = __import__("json").loads(raw) if isinstance(raw, str) else None
                except (ValueError, TypeError):
                    event = None
                if isinstance(event, dict):
                    events.append(event)
            next_token = result_page.get("NextToken")
            if not next_token:
                return result(events, None)
            if not isinstance(next_token, str) or len(next_token) > 8192 or next_token == token:
                raise CloudPollError("Provider returned an invalid page token")
            token = next_token
        return result(events, token)

    if provider not in {"azure_activity", "entra_signin"}:
        raise CloudPollError("Unsupported cloud provider")
    tenant_id = str(config.get("tenant_id", ""))
    client_id = str(config.get("client_id", ""))
    with httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=False) as client:
        if provider == "azure_activity":
            subscription_id = str(config.get("subscription_id", ""))
            token = _oauth_token(
                client,
                tenant_id,
                client_id,
                credentials.get("client_secret", ""),
                "https://management.azure.com/.default",
            )
            url = (
                "https://management.azure.com/subscriptions/"
                f"{subscription_id}/providers/Microsoft.Insights/eventtypes/management/values"
            )
            params = {
                "api-version": "2015-04-01",
                "$filter": f"eventTimestamp ge '{_iso(since)}' and eventTimestamp le '{_iso(now)}'",
            }
            events, next_page = _follow_pages(
                client,
                marker or url,
                {"Authorization": f"Bearer {token}"},
                None if marker else params,
                "management.azure.com",
            )
            return result(events, next_page)

        token = _oauth_token(
            client,
            tenant_id,
            client_id,
            credentials.get("client_secret", ""),
            "https://graph.microsoft.com/.default",
        )
        url = "https://graph.microsoft.com/v1.0/auditLogs/signIns"
        params = {
            "$top": "100",
            "$filter": f"createdDateTime ge {_iso(since)} and createdDateTime le {_iso(now)}",
        }
        events, next_page = _follow_pages(
            client,
            marker or url,
            {"Authorization": f"Bearer {token}"},
            None if marker else params,
            "graph.microsoft.com",
        )
        return result(events, next_page)
