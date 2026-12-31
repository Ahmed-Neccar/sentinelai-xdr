"""Effective retention caps, pure calculations and fake entitlement status only."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock
from uuid import UUID

import pytest
from app.core import licensing
from app.core.lifecycle import effective_event_retention, effective_upload_retention

SITE = UUID(int=1)


@pytest.mark.parametrize(
    "plan,days,archive,upload,expected,expected_upload",
    [
        ("Demo/Free", 90, 0, 30, (7, 0), 7),
        ("Demo/Free", 5, 15, 3, (5, 2), 3),
        ("Demo/Free", 7, 0, 7, (7, 0), 7),
        ("Pro", 90, 0, 90, (30, 0), 30),
        ("Pro", 25, 10, 30, (25, 5), 30),
        ("Pro", 15, 10, 15, (15, 10), 15),
        ("Enterprise", 90, 10, 120, (90, 10), 120),
    ],
)
def test_active_plan_caps_existing_defaults_without_modifying_settings(
    monkeypatch,
    plan,
    days,
    archive,
    upload,
    expected,
    expected_upload,
):
    db = Mock()
    status = Mock(return_value={"write": True, "plan": plan})
    monkeypatch.setattr(licensing, "configured", lambda: True)
    monkeypatch.setattr(licensing, "status", status)

    def cap(value):
        return licensing.effective_plan_retention(db, SITE, value)

    assert effective_event_retention(days, archive, cap) == expected
    assert effective_upload_retention(upload, cap) == expected_upload
    assert status.call_count == 2
    assert all(call.args == (db, SITE) for call in status.call_args_list)
    assert not db.mock_calls


@pytest.mark.parametrize(
    "status_payload",
    [
        {"write": False, "plan": "Pro"},
        {"write": True, "plan": "unknown"},
        {},
    ],
)
def test_invalid_or_inactive_plan_returns_no_cleanup_duration(monkeypatch, status_payload):
    db = Mock()
    monkeypatch.setattr(licensing, "configured", lambda: True)
    monkeypatch.setattr(licensing, "status", Mock(return_value=status_payload))

    def cap(value):
        return licensing.effective_plan_retention(db, SITE, value)

    assert effective_event_retention(90, 0, cap) is None
    assert effective_upload_retention(30, cap) is None
    assert not db.mock_calls


def test_unconfigured_lab_keeps_configured_durations_without_license_read(monkeypatch):
    db = Mock()
    status = Mock()
    monkeypatch.setattr(licensing, "configured", lambda: False)
    monkeypatch.setattr(licensing, "status", status)

    def cap(value):
        return licensing.effective_plan_retention(db, SITE, value)

    assert effective_event_retention(90, 8, cap) == (90, 8)
    assert effective_upload_retention(30, cap) == 30
    status.assert_not_called()
    assert not db.mock_calls


@pytest.mark.parametrize("days,archive", [(0, 0), (True, 0), (1, -1), (1, 3651)])
def test_malformed_stored_event_policy_never_requests_cap(days, archive):
    cap = Mock()
    with pytest.raises(ValueError):
        effective_event_retention(days, archive, cap)
    cap.assert_not_called()


@pytest.mark.parametrize("days", [0, True, 3651])
def test_malformed_stored_upload_policy_never_requests_cap(days):
    cap = Mock()
    with pytest.raises(ValueError):
        effective_upload_retention(days, cap)
    cap.assert_not_called()


@pytest.mark.parametrize("invalid_cap", [0, True, 1000])
def test_invalid_cap_cannot_become_destructive_duration(invalid_cap):
    with pytest.raises(ValueError):
        effective_event_retention(7, 1, lambda _: invalid_cap)
    with pytest.raises(ValueError):
        effective_upload_retention(7, lambda _: invalid_cap)


@pytest.mark.parametrize("active", [True, False])
def test_settings_read_exposes_effective_and_preserves_stored_defaults(monkeypatch, active):
    from app.api.v1 import meta

    db = Mock()
    db.scalar.side_effect = [None, None]
    monkeypatch.setattr(meta.settings, "retention_days", 90)
    monkeypatch.setattr(meta.settings, "upload_retention_days", 30)
    monkeypatch.setattr(licensing, "configured", lambda: True)
    monkeypatch.setattr(
        licensing, "status", Mock(return_value={"write": active, "plan": "Demo/Free"})
    )
    result = meta.get_settings(db, SimpleNamespace(organization_id=SITE))
    assert (result["retention_days"], result["archive_days"], result["upload_retention_days"]) == (
        90,
        0,
        30,
    )
    expected = (7, 0, 7) if active else (None, None, None)
    assert (
        result["effective_retention_days"],
        result["effective_archive_days"],
        result["effective_upload_retention_days"],
    ) == expected
    assert result["retention_cleanup_enabled"] is active
    db.add.assert_not_called()
    db.commit.assert_not_called()


NOW = datetime(2027, 1, 1, tzinfo=UTC)


class FixedClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW


def worker_fixture(monkeypatch, *, active=True):
    # Invoke only the task's Python body with *all* data/filesystem operations
    # replaced. No actual Celery scheduling, DB, file lookup or deletion.
    from app.workers import tasks

    catalog, db = MagicMock(), MagicMock()
    catalog.scalars.return_value = [SITE]
    db.scalar.side_effect = [
        SimpleNamespace(value={"days": 5, "archive_days": 10}),
        SimpleNamespace(value={"days": 90}),
    ]
    db.scalars.return_value = []
    db.execute.side_effect = AssertionError("Unexpected real SQL path")
    catalog_context, db_context = MagicMock(), MagicMock()
    catalog_context.__enter__.return_value = catalog
    db_context.__enter__.return_value = db
    monkeypatch.setattr(tasks, "SessionLocal", Mock(side_effect=[catalog_context, db_context]))
    monkeypatch.setattr(tasks, "set_organization_context", Mock())
    monkeypatch.setattr(tasks, "datetime", FixedClock)
    monkeypatch.setattr(tasks, "Path", Mock())
    monkeypatch.setattr(
        tasks, "safe_upload_path", Mock(side_effect=AssertionError("No file lookup"))
    )
    sweep = Mock(return_value={"deleted": 0, "archived": 0, "purged": 0})
    monkeypatch.setattr(tasks, "sweep", sweep)
    monkeypatch.setattr(licensing, "configured", lambda: True)
    state = {"write": active, "plan": "Demo/Free"}
    monkeypatch.setattr(licensing, "status", Mock(side_effect=lambda *_: state.copy()))
    return tasks, db, sweep, state


def test_mocked_worker_caps_event_and_upload_query_durations(monkeypatch):
    tasks, db, sweep, _ = worker_fixture(monkeypatch)
    result = tasks.cleanup_expired_events_task.run(batch_size=3)
    assert result["events_deleted"] == result["upload_files_deleted"] == 0
    assert result["organizations_with_license_skip"] == 0
    sweep.assert_called_once()
    assert sweep.call_args.args[1:] == (SITE, NOW, 5, 2, 3)
    db.scalars.assert_called_once()
    statement = db.scalars.call_args.args[0]
    assert NOW - timedelta(days=7) in statement.compile().params.values()
    db.execute.assert_not_called()
    db.commit.assert_not_called()
    tasks.safe_upload_path.assert_not_called()


def test_mocked_worker_inactive_license_never_reaches_cleanup(monkeypatch):
    tasks, db, sweep, _ = worker_fixture(monkeypatch, active=False)
    result = tasks.cleanup_expired_events_task.run()
    assert result["organizations_with_license_skip"] == 1
    assert result["events_deleted"] == result["upload_files_deleted"] == 0
    sweep.assert_not_called()
    db.scalar.assert_not_called()
    db.scalars.assert_not_called()
    db.execute.assert_not_called()
    db.commit.assert_not_called()
    tasks.Path.assert_not_called()
    tasks.safe_upload_path.assert_not_called()


def test_mocked_worker_rechecks_license_after_each_batch_commit(monkeypatch):
    tasks, db, sweep, state = worker_fixture(monkeypatch)
    # This receipt is synthetic; the fake sweep never accesses any rows.
    sweep.return_value = {"deleted": 1, "archived": 0, "purged": 0}
    db.commit.side_effect = lambda: state.update(write=False)
    result = tasks.cleanup_expired_events_task.run(batch_size=1)
    assert result["events_deleted"] == 1
    assert result["organizations_with_license_skip"] == 1
    sweep.assert_called_once()
    db.commit.assert_called_once()
    db.scalars.assert_not_called()
    db.execute.assert_not_called()
    tasks.Path.assert_not_called()
    tasks.safe_upload_path.assert_not_called()
