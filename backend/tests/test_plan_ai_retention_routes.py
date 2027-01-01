"""Plan gates at API entry points, with fake sessions and no external calls."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock
from uuid import UUID

import pytest
from app.api.v1 import advisor, event_search, meta
from app.core import licensing
from app.core.errors import AppError
from app.schemas.common import TokenUser

ACTOR = TokenUser(
    id=UUID(int=1),
    organization_id=UUID(int=2),
    roles=["administrator"],
    email="fixture@example.invalid",
    full_name="Fixture",
    is_active=True,
)
CASE_ID = UUID(int=3)


def entitlement(monkeypatch, name, *, configured=True):
    monkeypatch.setattr(licensing, "configured", lambda: configured)
    status = Mock(return_value={"write": True, "plan": name})
    monkeypatch.setattr(licensing, "status", status)
    return status


def mock_db():
    db = MagicMock()
    db.get_bind.return_value.dialect.name = "sqlite"
    db.execute.return_value.mappings.return_value.all.return_value = []
    return db


def assert_denied(exc, code):
    assert (exc.value.status_code, exc.value.code) == (403, code)


@pytest.mark.parametrize(
    "name,allowed", [("Demo/Free", False), ("Pro", True), ("Enterprise", True)]
)
def test_ai_search_endpoints_gate_before_evidence_query(monkeypatch, name, allowed):
    status = entitlement(monkeypatch, name)
    report = Mock(return_value={"synthetic": True})
    monkeypatch.setattr(advisor, "report", report)
    monkeypatch.setattr(event_search_settings(), "assistant_enabled", True)
    db = mock_db()
    if allowed:
        assert advisor.natural(advisor.Question(question="fixture"), db, ACTOR) == {
            "synthetic": True
        }
        assert event_search.summarize(event_search.EventSearch(), db, ACTOR)["matched"] == 0
        report.assert_called_once()
        db.execute.assert_called_once()
    else:
        for call in (
            lambda: advisor.natural(advisor.Question(question="fixture"), db, ACTOR),
            lambda: event_search.summarize(event_search.EventSearch(), db, ACTOR),
        ):
            with pytest.raises(AppError) as exc:
                call()
            assert_denied(exc, "plan_feature_denied")
        report.assert_not_called()
        db.execute.assert_not_called()
        db.get_bind.assert_not_called()
    assert status.call_count == 2
    assert all(call.args == (db, ACTOR.organization_id) for call in status.call_args_list)


def event_search_settings():
    from app.core.config import settings

    return settings


def test_disabled_assistant_and_unconfigured_lab_are_unchanged(monkeypatch):
    status = entitlement(monkeypatch, "Demo/Free", configured=False)
    monkeypatch.setattr(event_search_settings(), "assistant_enabled", False)
    report = Mock(return_value={"synthetic": True})
    monkeypatch.setattr(advisor, "report", report)
    db = mock_db()
    assert advisor.natural(advisor.Question(question="fixture"), db, ACTOR) == {"synthetic": True}
    with pytest.raises(AppError) as exc:
        event_search.summarize(event_search.EventSearch(), db, ACTOR)
    assert (exc.value.status_code, exc.value.code) == (404, "disabled")
    status.assert_not_called()


@pytest.mark.parametrize("name,allowed", [("Demo/Free", False), ("Pro", True)])
def test_case_advice_plan_gate_precedes_audit_and_fake_provider(monkeypatch, name, allowed):
    status = entitlement(monkeypatch, name)
    db = mock_db()
    db.scalar.return_value = SimpleNamespace(status="new", severity="high")
    audit = Mock()
    provider = AsyncMock(return_value={"state": "unavailable"})
    monkeypatch.setattr(advisor, "write_audit", audit)
    monkeypatch.setattr(advisor, "generate", provider)
    monkeypatch.setattr(advisor, "client_ip", lambda _: None)
    if allowed:
        result = advisor.advice(CASE_ID, advisor.Decision(), db, ACTOR, Mock())
        assert result["model"]["state"] == "unavailable"
        assert result["execution"] == "disabled"
        provider.assert_awaited_once()
        assert audit.call_count == 2
    else:
        with pytest.raises(AppError) as exc:
            advisor.advice(CASE_ID, advisor.Decision(), db, ACTOR, Mock())
        assert_denied(exc, "plan_feature_denied")
        audit.assert_not_called()
        provider.assert_not_awaited()
        db.commit.assert_not_called()
    status.assert_called_once_with(db, ACTOR.organization_id)


def test_case_advice_preserves_tenant_not_found_before_plan_check(monkeypatch):
    status = entitlement(monkeypatch, "Demo/Free")
    db = mock_db()
    db.scalar.return_value = None
    with pytest.raises(AppError) as exc:
        advisor.advice(CASE_ID, advisor.Decision(), db, ACTOR, Mock())
    assert (exc.value.status_code, exc.value.code) == (404, "not_found")
    status.assert_not_called()


@pytest.mark.parametrize(
    "name,days,archive,allowed",
    [
        ("Demo/Free", 7, 0, True),
        ("Demo/Free", 7, 1, False),
        ("Pro", 29, 1, True),
        ("Pro", 30, 1, False),
        ("Enterprise", 90, 10, True),
    ],
)
def test_retention_put_gates_hot_plus_archive_before_mutation(
    monkeypatch, name, days, archive, allowed
):
    entitlement(monkeypatch, name)
    db = mock_db()
    row = SimpleNamespace(value={"days": 2, "archive_days": 0})
    read = Mock(return_value=row)
    audit = Mock()
    monkeypatch.setattr(advisor, "retention_row", read)
    monkeypatch.setattr(advisor, "write_audit", audit)
    monkeypatch.setattr(advisor, "client_ip", lambda _: None)
    policy = advisor.Policy(days=days, archive_days=archive)
    if allowed:
        assert advisor.configure(policy, db, ACTOR, Mock()) == policy
        assert row.value == {"days": days, "archive_days": archive}
        audit.assert_called_once()
        db.commit.assert_called_once()
    else:
        with pytest.raises(AppError) as exc:
            advisor.configure(policy, db, ACTOR, Mock())
        assert_denied(exc, "plan_retention_denied")
        read.assert_not_called()
        audit.assert_not_called()
        db.add.assert_not_called()
        db.commit.assert_not_called()
        assert row.value == {"days": 2, "archive_days": 0}


@pytest.mark.parametrize(
    "name,payload,allowed",
    [
        ("Demo/Free", {"retention_days": 6, "archive_days": 1}, True),
        ("Demo/Free", {"archive_days": 1}, False),
        ("Demo/Free", {"retention_days": 6, "upload_retention_days": 8}, False),
        ("Pro", {"retention_days": 30, "archive_days": 1}, False),
        ("Enterprise", {"retention_days": 90, "archive_days": 10}, True),
    ],
)
def test_settings_patch_checks_combined_policy_and_upload_before_mutation(
    monkeypatch, name, payload, allowed
):
    entitlement(monkeypatch, name)
    db = mock_db()
    old = {"days": 7, "archive_days": 0}
    row = SimpleNamespace(value=old.copy())
    db.scalar.return_value = row
    audit = Mock()
    monkeypatch.setattr(meta, "write_audit", audit)
    monkeypatch.setattr(meta, "get_settings", Mock(return_value={"fixture": True}))
    request = meta.SettingsPatch(**payload)
    if allowed:
        assert meta.patch_settings(request, db, ACTOR) == {"fixture": True}
        assert row.value == {
            "days": payload["retention_days"],
            "archive_days": payload["archive_days"],
        }
        audit.assert_called_once()
        db.commit.assert_called_once()
    else:
        with pytest.raises(AppError) as exc:
            meta.patch_settings(request, db, ACTOR)
        assert_denied(exc, "plan_retention_denied")
        assert row.value == old
        db.add.assert_not_called()
        db.commit.assert_not_called()
        audit.assert_not_called()
        if "upload_retention_days" in payload:
            db.execute.assert_not_called()
            db.scalar.assert_not_called()


def test_ungated_lab_retention_keeps_existing_config_behavior(monkeypatch):
    status = entitlement(monkeypatch, "Demo/Free", configured=False)
    db = mock_db()
    row = SimpleNamespace(value={"days": 7})
    db.scalar.return_value = row
    monkeypatch.setattr(meta, "write_audit", Mock())
    monkeypatch.setattr(meta, "get_settings", Mock(return_value={}))
    meta.patch_settings(meta.SettingsPatch(retention_days=180), db, ACTOR)
    assert row.value == {"days": 180}
    db.commit.assert_called_once()
    status.assert_not_called()
