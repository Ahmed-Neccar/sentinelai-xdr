"""Read-only project audit-log polling with a durable, bounded pagination window."""

from datetime import UTC, datetime
from typing import Any

import httpx
import jwt

from app.connectors.cloud import HTTP_TIMEOUT, PAGE_LIMIT, CloudPollError, _iso, _request

TOKEN_URL = "https://oauth2.googleapis.com/token"  # noqa: S105 - public endpoint
SCOPE = "https://www.googleapis.com/auth/logging.read"
ENTRIES_URL = "https://logging.googleapis.com/v2/entries:list"


def _curate_entry(row: dict[str, Any]) -> dict[str, Any]:
    """Never spool arbitrary audit request/response bodies."""
    payload = row.get("protoPayload")
    payload = payload if isinstance(payload, dict) else {}
    result: dict[str, Any] = {key: row.get(key) for key in ("timestamp", "logName", "insertId")}
    result["protoPayload"] = {
        key: payload.get(key) for key in ("methodName", "serviceName", "resourceName")
    }
    for key, value in (
        ("authenticationInfo", "principalEmail"),
        ("requestMetadata", "callerIp"),
        ("status", "code"),
    ):
        nested = payload.get(key)
        if isinstance(nested, dict):
            result["protoPayload"][key] = {value: nested.get(value)}
    return result


def poll_google_events(
    config: dict[str, Any],
    credentials: dict[str, str],
    since: datetime,
    now: datetime,
    continuation: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], datetime, bool, dict[str, str] | None]:
    # Keep the exact original query for every page, including after a worker restart.
    if continuation:
        since = datetime.fromisoformat(continuation["start"])
        now = datetime.fromisoformat(continuation["end"])
    start, end = _iso(since), _iso(now)
    if since.tzinfo is None or now.tzinfo is None or since > now:
        raise CloudPollError("Invalid Google Logging poll window")

    issued = int(datetime.now(UTC).timestamp())
    try:
        assertion = jwt.encode(
            {
                "iss": config["client_email"],
                "scope": SCOPE,
                "aud": TOKEN_URL,
                "iat": issued,
                "exp": issued + 300,
            },
            credentials["private_key"],
            algorithm="RS256",
        )
    except (KeyError, ValueError, TypeError, jwt.PyJWTError) as exc:
        raise CloudPollError("Google Logging credentials are invalid") from exc

    params: dict[str, Any] = {
        "resourceNames": [f"projects/{config['project_id']}"],
        "filter": (
            f'timestamp >= "{start}" AND timestamp <= "{end}" '
            'AND log_id("cloudaudit.googleapis.com/activity")'
        ),
        "orderBy": "timestamp asc",
        "pageSize": 50,
    }
    if continuation:
        params["pageToken"] = continuation["token"]
    events: list[dict[str, Any]] = []
    with httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=False) as client:
        response = _request(
            client,
            "POST",
            TOKEN_URL,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            },
        )
        token = response.json().get("access_token")
        if not isinstance(token, str) or not token:
            raise CloudPollError("Google Logging returned no access token")
        for _ in range(PAGE_LIMIT):
            response = _request(
                client,
                "POST",
                ENTRIES_URL,
                headers={"Authorization": f"Bearer {token}"},
                json=params,
            )
            body = response.json()
            if not isinstance(body, dict) or not isinstance(body.get("entries", []), list):
                raise CloudPollError("Google Logging returned an invalid page")
            if any(not isinstance(row, dict) for row in body.get("entries", [])):
                raise CloudPollError("Google Logging returned an invalid entry")
            events.extend(_curate_entry(row) for row in body.get("entries", []))
            next_token = body.get("nextPageToken")
            if not next_token:
                return events, now, False, None
            if not isinstance(next_token, str) or len(next_token) > 8192:
                raise CloudPollError("Google Logging returned an invalid page token")
            if next_token == params.get("pageToken"):
                raise CloudPollError("Google Logging repeated its page token")
            params["pageToken"] = next_token
    # Advance the durable timestamp only when the entire fixed window completes.
    return events, since, True, {"start": start, "end": end, "token": params["pageToken"]}
