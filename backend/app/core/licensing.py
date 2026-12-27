"""Optional, tenant-bound offline entitlements. No payment or network dependencies."""

import base64
import binascii
import json
import os
import time
from typing import Any
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.packages import LIMITS
from app.models import SensorRegistration, SystemSetting

KEY = "commercial_license"
DAY = 86_400


def _now() -> int:
    return int(time.time())


def configured() -> bool:
    return bool(os.getenv("SENTINEL_LICENSE_PUBLIC_KEY"))


def verified_snapshot(
    site: UUID, body: str, signature: str, *, stored: bool = False
) -> dict[str, Any]:
    try:
        key = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(os.environ["SENTINEL_LICENSE_PUBLIC_KEY"], validate=True)
        )
        sig = base64.b64decode(signature, validate=True)
        try:
            key.verify(sig, body.encode())
        except InvalidSignature:
            if not stored:
                raise
            previous = os.environ["SENTINEL_LICENSE_PREVIOUS_PUBLIC_KEY"]
            Ed25519PublicKey.from_public_bytes(base64.b64decode(previous, validate=True)).verify(
                sig, body.encode()
            )
        value = json.loads(body)
    except (KeyError, ValueError, TypeError, binascii.Error, InvalidSignature):
        raise AppError(422, "invalid_license", "License signature or document is invalid") from None
    common = {"site", "revision", "kind"}
    if (
        not isinstance(value, dict)
        or value.get("site") != str(site)
        or type(value.get("revision")) is not int
        or not 0 < value["revision"] <= 2**53 - 1
    ):
        raise AppError(422, "invalid_license", "Invalid license site or revision")
    if value.get("kind") == "revoke" and value.keys() == common:
        return value
    if (
        value.keys() != common | {"plan", "seats", "start", "end", "grace"}
        or value["kind"] not in ("trial", "paid")
        or not isinstance(value["plan"], str)
        or value["plan"] not in LIMITS
        or any(type(value[k]) is not int for k in ("seats", "start", "end", "grace"))
        or not 0 < value["start"] < value["end"] <= 2**53 - 1
        or not 0 < value["seats"] <= 2**31 - 1
        or not 0 <= value["grace"] <= 3 * DAY
    ):
        raise AppError(422, "invalid_license", "Invalid license entitlement")
    cap = LIMITS[value["plan"]][1]
    if (cap is not None and value["seats"] > cap) or (
        value["kind"] == "trial" and (value["grace"] or value["end"] - value["start"] > 14 * DAY)
    ):
        raise AppError(422, "invalid_license", "License exceeds package or trial limits")
    return value


def lock(db: Session, site: UUID) -> None:
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"license:{site}"},
    )


def _record(db: Session) -> SystemSetting | None:
    return db.scalar(select(SystemSetting).where(SystemSetting.key == KEY).with_for_update())


def activate(db: Session, site: UUID, body: str, signature: str) -> dict[str, Any]:
    if not configured():
        raise AppError(503, "license_not_configured", "Offline license verifier is not configured")
    value = verified_snapshot(site, body, signature)
    lock(db, site)
    row = _record(db)
    old = row.value if row else {}
    now = _now()
    if now < old.get("observed_at", 0) or value["revision"] <= old.get("revision", 0):
        raise AppError(409, "license_rollback", "License clock or revision moved backwards")
    if value["kind"] != "revoke" and not value["start"] <= now < value["end"]:
        raise AppError(422, "invalid_license", "License is not currently valid")
    if value["kind"] == "trial" and old.get("revision"):
        raise AppError(409, "trial_already_used", "A trial cannot be reactivated")
    state = {
        "body": body,
        "signature": signature,
        "revision": value["revision"],
        "observed_at": now,
    }
    if row:
        row.value = state
    else:
        db.add(SystemSetting(key=KEY, value=state))
    db.flush()
    return value


def status(db: Session, site: UUID) -> dict[str, Any]:
    lock(db, site)
    count = (
        db.scalar(
            select(func.count())
            .select_from(SensorRegistration)
            .where(
                SensorRegistration.organization_id == site, SensorRegistration.status == "active"
            )
        )
        or 0
    )
    result: dict[str, Any] = {
        "enforced": configured(),
        "phase": "unconfigured",
        "plan": None,
        "devices": count,
        "seats": None,
        "read": True,
        "write": not configured(),
        "revision": 0,
        "expires_at": None,
    }
    if not configured():
        return result
    row = _record(db)
    if row is None:
        return {**result, "phase": "inactive"}
    state = row.value
    license = verified_snapshot(site, state["body"], state["signature"], stored=True)
    now = _now()
    if state["revision"] != license["revision"] or now < state["observed_at"]:
        return {**result, "phase": "clock_rollback", "revision": license["revision"]}
    row.value = {**state, "observed_at": now}
    if license["kind"] == "revoke":
        return {**result, "phase": "revoked", "revision": license["revision"]}
    phase = (
        license["kind"]
        if now < license["end"]
        else ("grace" if now < license["end"] + license["grace"] else "expired")
    )
    return {
        **result,
        "phase": phase,
        "plan": license["plan"],
        "seats": license["seats"],
        "revision": license["revision"],
        "expires_at": license["end"],
        "write": phase in ("paid", "trial", "grace") and count <= license["seats"],
    }


def require_ingestion(db: Session, site: UUID, *, enroll: bool = False) -> None:
    if not configured():
        return
    entitlement = status(db, site)
    allowed = entitlement["write"] and (
        not enroll
        or (entitlement["phase"] != "grace" and entitlement["devices"] < entitlement["seats"])
    )
    if not allowed:
        # Persist the monotonic observation even when a write is refused, while
        # leaving caller data changes uncommitted (call before any mutations).
        db.commit()
        raise AppError(403, "license_required", "Active license and device capacity required")
