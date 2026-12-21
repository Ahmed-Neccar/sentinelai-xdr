"""Passive audit export reader. Checkpoints bind to an append-only stream."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from types import MappingProxyType

from .passive_logs import SOURCES, decode


@dataclass(frozen=True)
class Adapter:
    scope: str
    envelope: str
    identifier: str
    timestamp: str
    action: str
    actor: str


ADAPTERS = MappingProxyType(
    {
        **{name: Adapter("local.read", "", "id", "time", "action", "user") for name in SOURCES},
        "microsoft_365": Adapter(
            "ActivityFeed.Read", "", "Id", "CreationTime", "Operation", "UserId"
        ),
        "google_workspace": Adapter(
            "https://www.googleapis.com/auth/admin.reports.audit.readonly",
            "items",
            "id.uniqueQualifier",
            "id.time",
            "operation",
            "actor.email",
        ),
        "microsoft_defender": Adapter(
            "SecurityAlert.Read.All", "value", "id", "createdDateTime", "title", "userPrincipalName"
        ),
        "active_directory": Adapter(
            "Event Log Readers",
            "Events",
            "EventRecordID",
            "TimeCreated",
            "EventID",
            "TargetUserName",
        ),
        "entra_signin": Adapter(
            "AuditLog.Read.All",
            "value",
            "id",
            "createdDateTime",
            "appDisplayName",
            "userPrincipalName",
        ),
        "okta": Adapter(
            "okta.logs.read", "", "uuid", "published", "eventType", "actor.alternateId"
        ),
        "aws_cloudtrail": Adapter(
            "cloudtrail:LookupEvents",
            "Records",
            "eventID",
            "eventTime",
            "eventName",
            "userIdentity.arn",
        ),
        "azure_activity": Adapter(
            "Microsoft.Insights/eventtypes/values/read",
            "value",
            "eventDataId",
            "eventTimestamp",
            "operationName.value",
            "caller",
        ),
        "gcp_audit": Adapter(
            "logging.logEntries.list",
            "entries",
            "insertId",
            "timestamp",
            "protoPayload.methodName",
            "protoPayload.authenticationInfo.principalEmail",
        ),
    }
)


def _field(row, path, optional=False):
    value = row
    for part in path.split("."):
        if optional and isinstance(value, dict) and value.get(part) is None:
            return None
        value = value[part]
    if type(value) not in (str, int) or not str(value).strip():
        raise ValueError("invalid field")
    return str(value)


class AuditExport:
    """Use a distinct stream per tenant and log. Persist returned cursor after delivery."""

    def __init__(self, provider, stream, scopes):
        self.adapter = ADAPTERS[provider]
        if not stream.strip() or set(scopes) != {self.adapter.scope}:
            raise PermissionError("Expected only the provider read scope and a named stream")
        self.provider = provider
        self.stream = stream
        self.health = "untested"

    def _event(self, row):
        spec = self.adapter
        if self.provider == "aws_cloudtrail" and "CloudTrailEvent" in row:
            row = json.loads(row["CloudTrailEvent"])
        extra = {}
        if self.provider in SOURCES:
            row, extra = decode(self.provider, row)
        elif self.provider == "google_workspace":
            names = row["events"]
            if not isinstance(names, list) or not names:
                raise ValueError
            row = dict(row, operation=", ".join(_field(item, "name") for item in names))
            extra["application"] = _field(row, "id.applicationName")
        when = datetime.fromisoformat(_field(row, spec.timestamp))
        # Management Activity API exports CreationTime in UTC without a suffix.
        if self.provider == "microsoft_365" and when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        if when.tzinfo is None:
            raise ValueError("missing timezone")
        identity = [self.provider, self.stream, _field(row, spec.identifier)]
        if self.provider == "google_workspace":
            identity.extend([extra["application"], when.isoformat()])
        return {
            **extra,
            "source_name": self.provider,
            "dedup_key": sha256(json.dumps(identity).encode()).hexdigest(),
            "timestamp": when.astimezone(UTC).isoformat(),
            "action": _field(row, spec.action),
            "actor": _field(row, spec.actor, optional=True),
        }

    def test_connection(self, export):
        try:
            self.read(export, limit=1)
        except ValueError:
            return False
        return True

    def read(self, export, cursor=None, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid batch size")
        try:
            key = self.adapter.envelope
            if self.provider == "aws_cloudtrail" and "Events" in export:
                key = "Events"
            rows = export[key] if key else export
            if not isinstance(rows, list):
                raise TypeError
            start, expected = (0, None) if cursor is None else cursor
            if type(start) is not int or not 0 <= start <= len(rows):
                raise ValueError
            digest = sha256(json.dumps([self.provider, self.stream]).encode())

            def include(row):
                digest.update(json.dumps(row, sort_keys=True, allow_nan=False).encode() + b"\n")

            for index in range(start):
                include(rows[index])
            if cursor is not None and expected != digest.hexdigest():
                raise ValueError
            end = min(start + limit, len(rows))
            events = []
            for row in rows[start:end]:
                events.append(self._event(row))
                include(row)
        except (KeyError, TypeError, ValueError, IndexError, OverflowError, RecursionError):
            self.health = "error"
            raise ValueError("Invalid audit export or checkpoint") from None
        self.health = "healthy"
        return events, (end, digest.hexdigest()), end < len(rows)
