"""Allowlisted metadata from passive JSON event streams."""

import hashlib
import json
from datetime import UTC, datetime


class ContainerRowError(ValueError):
    """Expected malformed Docker/Kubernetes input, safe to quarantine as one row."""


def required(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise ContainerRowError("invalid event field")
    return value.strip()


def obj(value):
    if not isinstance(value, dict):
        raise ContainerRowError("expected object")
    return value


def docker(row, number):
    actor = obj(row.get("Actor", {}))
    target = required(actor.get("ID") or row.get("id"))
    action = required(row.get("Action") or row.get("status")).split(":", 1)[0]
    kind = required(row.get("Type", "container"))
    nanos = row.get("timeNano")
    if nanos is None and type(row.get("time")) is int:
        nanos = row["time"] * 10**9
    if type(nanos) is not int or nanos <= 0:
        raise ContainerRowError("invalid docker timestamp")
    try:
        event_time = datetime.fromtimestamp(nanos // 10**9, UTC).replace(
            microsecond=nanos % 10**9 // 1000
        )
    except (OverflowError, OSError, ValueError):
        # Platform datetime range errors describe this row, not a worker failure.
        raise ContainerRowError("invalid docker timestamp") from None
    digest = hashlib.sha256(json.dumps([kind, target, action, nanos]).encode()).hexdigest()
    return dict(
        event_time=event_time,
        event_type=f"docker.{kind}.{action}",
        dedup_key=digest,
        attributes={"actor_id": target, "action": action, "timeNano": nanos},
    )


def kubernetes(row, number):
    audit = required(row.get("auditID"))
    stage = required(row.get("stage"))
    verb = required(row.get("verb"))
    ref = obj(row.get("objectRef", {}))
    code = obj(row.get("responseStatus", {})).get("code")
    if code is not None and (type(code) is not int or not 100 <= code <= 599):
        raise ContainerRowError("invalid status")
    attrs = {
        "audit_id": audit,
        "stage": stage,
        "status": code,
        "user": required(obj(row.get("user", {})).get("username", "unknown")),
    }
    for key in ("namespace", "resource", "name"):
        if key in ref:
            attrs[key] = required(ref[key])
    return dict(
        event_time=required(row.get("stageTimestamp") or row.get("requestReceivedTimestamp")),
        event_type=f"kubernetes.{verb}",
        attributes=attrs,
        severity="medium" if code in (401, 403) else "informational",
        dedup_key=hashlib.sha256(json.dumps([audit, stage]).encode()).hexdigest(),
    )
