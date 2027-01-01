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

from app.core.config import settings
from app.core.errors import AppError
from app.core.internal_plan_policy import InternalPlanPolicy, policy_for
from app.core.packages import LIMITS
from app.models import SensorRegistration, SystemSetting

KEY = "commercial_license"
DAY = 86_400


def _now() -> int:
    return int(time.time())


def _verifier_key() -> str | None:
    # Environment overrides also support verifier rotation; Settings covers .env loading.
    return os.getenv("SENTINEL_LICENSE_PUBLIC_KEY", settings.license_public_key)


def configured() -> bool:
    return bool(_verifier_key())


def enforced() -> bool:
    """Production never enters an unrestricted lab mode, even without a verifier."""
    return not settings.is_development or configured()


def verified_snapshot(
    site: UUID, body: str, signature: str, *, stored: bool = False
) -> dict[str, Any]:
    try:
        key = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(_verifier_key() or "", validate=True)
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
        or any(type(value[k]) is not int for k in ("start", "end", "grace"))
        or not 0 < value["start"] < value["end"] <= 2**53 - 1
        or not (
            (value["plan"] == "Enterprise" and value["seats"] is None)
            or (type(value["seats"]) is int and 0 < value["seats"] <= 2**31 - 1)
        )
        or not 0 <= value["grace"] <= 3 * DAY
    ):
        raise AppError(422, "invalid_license", "Invalid license entitlement")
    cap = LIMITS[value["plan"]][1]
    if (cap is not None and (value["seats"] is None or value["seats"] > cap)) or (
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
        "enforced": enforced(),
        "phase": "unconfigured",
        "plan": None,
        "devices": count,
        "seats": None,
        "read": True,
        "write": not enforced(),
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
    if now < license["start"]:
        return {**result, "phase": "not_yet_valid", "revision": license["revision"]}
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
        "write": phase in ("paid", "trial", "grace")
        and (license["seats"] is None or count <= license["seats"]),
    }


def require_ingestion(db: Session, site: UUID, *, enroll: bool = False) -> None:
    if not enforced():
        return
    entitlement = status(db, site)
    allowed = entitlement["write"] and (
        not enroll
        or (
            entitlement["phase"] != "grace"
            and (entitlement["seats"] is None or entitlement["devices"] < entitlement["seats"])
        )
    )
    if not allowed:
        # Persist the monotonic observation even when a write is refused, while
        # leaving caller data changes uncommitted (call before any mutations).
        db.commit()
        raise AppError(403, "license_required", "Active license and device capacity required")


def _active_policy(db: Session, site: UUID, denial: str) -> InternalPlanPolicy:
    """Resolve a configured, valid entitlement; caller controls the transaction."""
    try:
        entitlement = status(db, site)
        if entitlement.get("write") is not True:
            raise ValueError("Inactive entitlement")
        return policy_for(entitlement["plan"])
    except (AppError, KeyError, TypeError, ValueError):
        raise AppError(403, denial, "Active plan entitlement required") from None


def require_plan_feature(db: Session, site: UUID, feature: str) -> None:
    """Gate an existing authorized action without committing the caller transaction."""
    if feature not in ("ai", "webhook"):
        raise AppError(403, "plan_feature_denied", "Unknown plan feature")
    if not enforced():
        # Explicit local lab mode, not a commercial Free entitlement.
        return
    policy = _active_policy(db, site, "plan_feature_denied")
    if not getattr(policy, feature):
        raise AppError(403, "plan_feature_denied", "Feature unavailable on this plan")


def require_plan_retention(db: Session, site: UUID, days: int) -> None:
    """Validate requested total retention, not a directive to delete stored data."""
    if type(days) is not int or days < 1:
        raise AppError(403, "plan_retention_denied", "Invalid retention request")
    if not enforced():
        # Explicit local lab mode, not a commercial Free entitlement.
        return
    policy = _active_policy(db, site, "plan_retention_denied")
    if policy.retention_limit_days is not None and days > policy.retention_limit_days:
        raise AppError(403, "plan_retention_denied", "Retention exceeds plan limit")


def effective_plan_retention(db: Session, site: UUID, days: int) -> int | None:
    """Cap configured active retention; None means no destructive sweep is authorized.

    Unconfigured local lab behavior is preserved. Caller owns the transaction,
    and must keep active/archive durations within the returned total.
    """
    if type(days) is not int or days < 1:
        return None
    if not enforced():
        return days
    try:
        policy = _active_policy(db, site, "plan_retention_denied")
    except AppError:
        return None
    limit = policy.retention_limit_days
    return days if limit is None else min(days, limit)
