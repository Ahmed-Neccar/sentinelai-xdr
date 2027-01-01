"""Capacity regression for the credential rotation handler using only fake rows."""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from app.api.v1 import ingest
from app.core.errors import AppError


@pytest.fixture
def rotation(monkeypatch):
    org = uuid4()
    sensor_id = uuid4()
    user = SimpleNamespace(
        email="sensor@example.test",
        hashed_password="old-hash",  # noqa: S106 - fake row, no real credentials
        token_version=4,
        is_active=False,
    )
    registration = SimpleNamespace(
        status="revoked",
        revoked_at=datetime.now(UTC),
        credential_user_id=uuid4(),
        data_source_id=uuid4(),
        public_key="fixture-public-key",
        last_request_counter=7,
    )
    actor = SimpleNamespace(organization_id=org, id=uuid4())
    db = Mock()
    db.scalar.return_value = registration
    db.get.return_value = user
    db.scalars.return_value.all.return_value = []
    history = Mock()
    lock = Mock()
    gate = Mock()
    hash_password = Mock(return_value="new-hash")
    audit = Mock()
    history.attach_mock(lock, "lock")
    history.attach_mock(db.scalar, "registration_query")
    history.attach_mock(gate, "capacity")
    history.attach_mock(hash_password, "hash_password")
    history.attach_mock(db.commit, "commit")
    monkeypatch.setattr(ingest, "license_configured", lambda: True)
    monkeypatch.setattr(ingest, "license_lock", lock)
    monkeypatch.setattr(ingest, "require_ingestion", gate)
    monkeypatch.setattr(ingest, "hash_password", hash_password)
    monkeypatch.setattr(ingest, "write_audit", audit)
    monkeypatch.setattr(ingest, "client_ip", lambda _: None)

    def rotate():
        return ingest.rotate_sensor_credential(
            sensor_id,
            ingest.SensorCredentialRotate(password=f"Synthetic-{uuid4()}"),
            db,
            actor,
            Mock(),
        )

    return SimpleNamespace(
        org=org,
        user=user,
        registration=registration,
        db=db,
        history=history,
        lock=lock,
        gate=gate,
        hash_password=hash_password,
        audit=audit,
        rotate=rotate,
    )


def test_revoked_rotation_denied_before_any_state_change(rotation):
    before_user = vars(rotation.user).copy()
    before_registration = vars(rotation.registration).copy()
    rotation.gate.side_effect = AppError(403, "license_required", "Fixture capacity full")

    with pytest.raises(AppError) as error:
        rotation.rotate()

    assert error.value.status_code == 403
    assert error.value.code == "license_required"
    assert vars(rotation.user) == before_user
    assert vars(rotation.registration) == before_registration
    rotation.lock.assert_called_once_with(rotation.db, rotation.org)
    rotation.gate.assert_called_once_with(rotation.db, rotation.org, enroll=True)
    rotation.hash_password.assert_not_called()
    rotation.audit.assert_not_called()
    rotation.db.scalars.assert_not_called()
    rotation.db.commit.assert_not_called()
    assert [call[0] for call in rotation.history.mock_calls] == [
        "lock", "registration_query", "capacity",
    ]


def test_revoked_rotation_checks_enrollment_before_activating(rotation):
    def check_capacity(*args, **kwargs):
        assert rotation.registration.status == "revoked"
        assert rotation.user.is_active is False

    rotation.gate.side_effect = check_capacity

    result = rotation.rotate()

    assert result["status"] == "active"
    rotation.lock.assert_called_once_with(rotation.db, rotation.org)
    rotation.gate.assert_called_once_with(rotation.db, rotation.org, enroll=True)
    assert [call[0] for call in rotation.history.mock_calls] == [
        "lock", "registration_query", "capacity", "hash_password", "commit",
    ]
    assert rotation.registration.status == "active"
    assert rotation.registration.revoked_at is None
    assert rotation.registration.public_key is None
    assert rotation.registration.last_request_counter == 0
    assert rotation.user.is_active is True
    assert rotation.user.token_version == 5
    rotation.audit.assert_called_once()


def test_active_rotation_does_not_consume_another_seat(rotation):
    rotation.registration.status = "active"
    rotation.registration.revoked_at = None
    rotation.user.is_active = True
    rotation.gate.side_effect = AppError(403, "license_required", "Fixture capacity full")

    result = rotation.rotate()

    assert result["status"] == "active"
    rotation.lock.assert_called_once_with(rotation.db, rotation.org)
    rotation.gate.assert_not_called()
    rotation.hash_password.assert_called_once()
    rotation.db.commit.assert_called_once()
    assert [call[0] for call in rotation.history.mock_calls] == [
        "lock", "registration_query", "hash_password", "commit",
    ]
