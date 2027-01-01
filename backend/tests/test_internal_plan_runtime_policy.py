"""Synthetic signed documents and mocked tenant state; no live activation or database."""
import base64
import json
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID

import pytest
from app.core import licensing
from app.core.config import settings
from app.core.errors import AppError
from app.core.packages import packages
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SITE = UUID("11111111-1111-4111-8111-111111111111")
NOW = 1_800_000_000


@pytest.fixture
def sign(monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "SENTINEL_LICENSE_PUBLIC_KEY",
        base64.b64encode(key.public_key().public_bytes_raw()).decode(),
    )
    monkeypatch.setattr(licensing, "_now", lambda: NOW)

    def document(plan="Starter", seats=2, omit=(), **changes):
        value = dict(
            site=str(SITE), revision=1, kind="paid", plan=plan, seats=seats,
            start=NOW - 1, end=NOW + 60, grace=0,
        ) | changes
        for field in omit:
            value.pop(field)
        body = json.dumps(value)
        sig = base64.b64encode(key.sign(body.encode())).decode()
        return body, sig

    return document


@pytest.mark.parametrize(
    ("plan", "seats", "allowed"),
    [
        ("Starter", 2, True), ("Starter", 3, False), ("Starter", None, False),
        ("Professional", 25, True), ("Professional", 26, False),
        ("Professional", None, False), ("Enterprise", 1000, True),
        ("Enterprise", None, True), ("Enterprise", True, False),
    ],
)
def test_signed_cap_boundaries(sign, plan, seats, allowed):
    body, sig = sign(plan, seats)
    if allowed:
        assert licensing.verified_snapshot(SITE, body, sig)["seats"] == seats
    else:
        with pytest.raises(AppError):
            licensing.verified_snapshot(SITE, body, sig)


def test_unlimited_is_explicit_and_tenant_bound(sign):
    body, sig = sign("Enterprise", None)
    with pytest.raises(AppError):
        licensing.verified_snapshot(SITE, body + " ", sig)
    with pytest.raises(AppError):
        licensing.verified_snapshot(UUID(int=2), body, sig)
    with pytest.raises(AppError):
        licensing.verified_snapshot(SITE, *sign("Enterprise", "unlimited"))
    with pytest.raises(AppError):
        licensing.verified_snapshot(SITE, *sign("Enterprise", None, omit=("seats",)))


@pytest.mark.parametrize(
    ("plan", "seats", "count", "write", "enroll"),
    [
        ("Starter", 2, 1, True, True), ("Starter", 2, 2, True, False),
        ("Starter", 2, 3, False, False), ("Professional", 25, 25, True, False),
        ("Professional", 25, 26, False, False), ("Enterprise", None, 100000, True, True),
        ("Enterprise", 3, 3, True, False),
    ],
)
def test_runtime_ingestion_caps(sign, monkeypatch, plan, seats, count, write, enroll):
    body, sig = sign(plan, seats)
    row = SimpleNamespace(value={"body": body, "signature": sig, "revision": 1,
                                 "observed_at": NOW - 1})
    db = Mock()
    db.scalar.return_value = count
    monkeypatch.setattr(licensing, "_record", lambda _: row)
    assert licensing.status(db, SITE)["write"] is write
    if write:
        licensing.require_ingestion(db, SITE)
    else:
        with pytest.raises(AppError):
            licensing.require_ingestion(db, SITE)
    if enroll:
        licensing.require_ingestion(db, SITE, enroll=True)
    else:
        with pytest.raises(AppError):
            licensing.require_ingestion(db, SITE, enroll=True)


@pytest.mark.parametrize(
    ("plan", "feature", "allowed"),
    [
        ("Starter", "ai", False), ("Starter", "webhook", False),
        ("Professional", "ai", True), ("Professional", "webhook", True),
        ("Enterprise", "ai", True), ("Enterprise", "webhook", True),
        ("Enterprise", "unknown", False),
    ],
)
def test_runtime_feature_gate(sign, monkeypatch, plan, feature, allowed):
    db = Mock()
    monkeypatch.setattr(licensing, "status", lambda *_: {"plan": plan, "write": True})
    if allowed:
        licensing.require_plan_feature(db, SITE, feature)
    else:
        with pytest.raises(AppError) as error:
            licensing.require_plan_feature(db, SITE, feature)
        assert error.value.status_code == 403
    db.commit.assert_not_called()


@pytest.mark.parametrize(
    ("plan", "days", "allowed"),
    [
        ("Starter", 7, True), ("Starter", 8, False),
        ("Professional", 30, True), ("Professional", 31, False),
        ("Enterprise", 90, True), ("Enterprise", 3650, True),
    ],
)
def test_runtime_retention_gate(sign, monkeypatch, plan, days, allowed):
    db = Mock()
    monkeypatch.setattr(licensing, "status", lambda *_: {"plan": plan, "write": True})
    if allowed:
        licensing.require_plan_retention(db, SITE, days)
    else:
        with pytest.raises(AppError) as error:
            licensing.require_plan_retention(db, SITE, days)
        assert error.value.status_code == 403
    db.commit.assert_not_called()


def test_denied_status_and_unconfigured_lab(sign, monkeypatch):
    db = Mock()
    monkeypatch.setattr(licensing, "status", lambda *_: {"plan": None, "write": False})
    with pytest.raises(AppError):
        licensing.require_plan_feature(db, SITE, "ai")
    with pytest.raises(AppError):
        licensing.require_plan_retention(db, SITE, 7)
    monkeypatch.delenv("SENTINEL_LICENSE_PUBLIC_KEY")
    licensing.require_plan_feature(db, SITE, "ai")
    licensing.require_plan_retention(db, SITE, 30)
    db.commit.assert_not_called()


def test_catalog_new_boundaries():
    assert list(packages(2)) == ["Starter"]
    assert list(packages(3)) == ["Professional"]
    assert list(packages(25)) == ["Professional"]
    assert list(packages(26)) == ["Enterprise"]


@pytest.mark.parametrize("kind", ["expired", "clock_rollback", "invalid_signature"])
def test_configured_invalid_or_inactive_policy_fails_closed(sign, monkeypatch, kind):
    body, sig = sign("Professional", 25, **(
        {"start": NOW - 100, "end": NOW - 1} if kind == "expired" else {}
    ))
    if kind == "invalid_signature":
        body += " "
    row = SimpleNamespace(value={
        "body": body, "signature": sig, "revision": 1,
        "observed_at": NOW + 1 if kind == "clock_rollback" else NOW - 1,
    })
    db = Mock()
    db.scalar.return_value = 0
    monkeypatch.setattr(licensing, "_record", lambda _: row)
    with pytest.raises(AppError) as denied:
        licensing.require_plan_feature(db, SITE, "ai")
    assert denied.value.code == "plan_feature_denied"
    with pytest.raises(AppError) as retention:
        licensing.require_plan_retention(db, SITE, 7)
    assert retention.value.code == "plan_retention_denied"
    db.commit.assert_not_called()


def test_unlimited_grace_does_not_allow_enrollment(sign, monkeypatch):
    body, sig = sign("Enterprise", None, start=NOW - 100, end=NOW - 1, grace=30)
    row = SimpleNamespace(value={"body": body, "signature": sig, "revision": 1,
                                 "observed_at": NOW - 2})
    db = Mock()
    db.scalar.return_value = 3
    monkeypatch.setattr(licensing, "_record", lambda _: row)
    licensing.require_ingestion(db, SITE)
    with pytest.raises(AppError) as denied:
        licensing.require_ingestion(db, SITE, enroll=True)
    assert denied.value.code == "license_required"


@pytest.mark.parametrize(
    ("plan", "days", "expected"),
    [
        ("Starter", 90, 7), ("Starter", 3, 3), ("Professional", 90, 30),
        ("Professional", 7, 7), ("Enterprise", 180, 180),
    ],
)
def test_effective_retention_caps_existing_defaults(sign, monkeypatch, plan, days, expected):
    db = Mock()
    monkeypatch.setattr(licensing, "status", lambda *_: {"plan": plan, "write": True})
    assert licensing.effective_plan_retention(db, SITE, days) == expected
    db.commit.assert_not_called()


def test_effective_retention_skip_invalid_and_preserve_unconfigured(sign, monkeypatch):
    db = Mock()
    monkeypatch.setattr(licensing, "status", lambda *_: {"plan": None, "write": False})
    assert licensing.effective_plan_retention(db, SITE, 90) is None
    monkeypatch.setattr(licensing, "status", lambda *_: {"plan": "unrecognized", "write": True})
    assert licensing.effective_plan_retention(db, SITE, 90) is None
    assert licensing.effective_plan_retention(db, SITE, True) is None
    monkeypatch.delenv("SENTINEL_LICENSE_PUBLIC_KEY")
    assert licensing.effective_plan_retention(db, SITE, 90) == 90
    db.commit.assert_not_called()


def test_future_signed_start_never_reports_active(sign, monkeypatch):
    body, sig = sign("Professional", 25, start=NOW + 1, end=NOW + 60)
    row = SimpleNamespace(value={"body": body, "signature": sig, "revision": 1,
                                 "observed_at": NOW - 1})
    db = Mock()
    db.scalar.return_value = 0
    monkeypatch.setattr(licensing, "_record", lambda _: row)
    snapshot = licensing.status(db, SITE)
    assert snapshot["phase"] == "not_yet_valid" and snapshot["write"] is False
    assert licensing.effective_plan_retention(db, SITE, 90) is None
    with pytest.raises(AppError):
        licensing.require_plan_feature(db, SITE, "ai")


@pytest.mark.parametrize("key", [None, ""])
def test_production_verifier_absence_never_enters_unrestricted_lab_mode(monkeypatch, key):
    monkeypatch.setattr(settings, "sentinel_env", "production")
    monkeypatch.setattr(settings, "license_public_key", None)
    if key is None:
        monkeypatch.delenv("SENTINEL_LICENSE_PUBLIC_KEY", raising=False)
    else:
        monkeypatch.setenv("SENTINEL_LICENSE_PUBLIC_KEY", key)
    db = Mock()
    db.scalar.return_value = 0
    snapshot = licensing.status(db, SITE)
    assert snapshot["enforced"] is True and snapshot["write"] is False
    for enroll in (False, True):
        with pytest.raises(AppError, match="Active license"):
            licensing.require_ingestion(db, SITE, enroll=enroll)
    for feature in ("ai", "webhook"):
        with pytest.raises(AppError):
            licensing.require_plan_feature(db, SITE, feature)
    with pytest.raises(AppError):
        licensing.require_plan_retention(db, SITE, 7)
    assert licensing.effective_plan_retention(db, SITE, 90) is None

def test_worker_rechecks_missing_production_verifier_before_import(monkeypatch):
    from app.ingestion import service

    monkeypatch.setattr(settings, "sentinel_env", "production")
    monkeypatch.setattr(settings, "license_public_key", None)
    monkeypatch.delenv("SENTINEL_LICENSE_PUBLIC_KEY", raising=False)
    monkeypatch.setattr(service, "set_organization_context", Mock())
    monkeypatch.setattr(service, "load_records", Mock())
    monkeypatch.setattr(service, "run_detection_for_job", Mock())
    job = SimpleNamespace(status="queued", error=None, completed_at=None)
    db = Mock()
    db.get.return_value = job
    db.scalar.return_value = 0
    service.process_ingestion_job(UUID(int=5), SITE, session_factory=lambda: db)
    assert job.status == "failed"
    assert job.error == "Active license and device capacity required"
    assert [call[0] for call in db.mock_calls][:2] == ["execute", "get"]
    db.flush.assert_not_called()
    service.load_records.assert_not_called()
    service.run_detection_for_job.assert_not_called()
    db.close.assert_called_once()