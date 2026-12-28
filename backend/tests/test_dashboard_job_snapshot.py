"""Synthetic READ COMMITTED boundary, without a database or a running app."""

import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID

from app.api.v1.meta import dashboard

STAMP = datetime(2026, 1, 2, tzinfo=UTC)
CREATED = STAMP - timedelta(minutes=3)


def job(number, status):
    return SimpleNamespace(
        id=UUID(int=number), status=status, original_filename="synthetic",
        created_at=CREATED - timedelta(minutes=number - 1),
    )


class ChangingSession:
    """Finish one job and insert its event atomically after the chosen read."""

    def __init__(self, change_after):
        self.change_after = change_after
        self.reads = 0

    def execute(self, statement):
        done = self.reads >= self.change_after
        self.reads += 1
        result = Mock()
        jobs = [job(1, "completed" if done else "queued"), job(2, "completed")]
        queued, oldest = (0, None) if done else (1, CREATED)
        result.one.return_value = queued, oldest
        result.all.return_value = [
            SimpleNamespace(
                events=int(done), open_cases=0, severity=level, amount=amount,
                event_time=CREATED if done else None, ingested_at=STAMP if done else None,
                queued=queued, oldest=oldest, snapshot_at=STAMP,
                job_id=j.id, job_status=j.status, filename=j.original_filename,
                job_created_at=j.created_at,
            )
            for j in jobs
            for level, amount in ([("high", 1), ("low", 2)] if done else [(None, None)])
        ]
        return result

    def scalars(self, statement):
        done = self.reads >= self.change_after
        self.reads += 1
        result = Mock()
        result.all.return_value = [job(1, "completed" if done else "queued"), job(2, "completed")]
        return result


class TestDashboardJobSnapshot(unittest.TestCase):
    def test_commit_between_reads(self):
        for boundary in (1, 2):
            with self.subTest(after=boundary):
                db = ChangingSession(boundary)
                data = dashboard(db, None)
                self.assertEqual(data["event_count"], 0)
                self.assertEqual(data["ingestion"]["queued"], 1)
                self.assertEqual(data["recent_jobs"][0]["status"], "queued")
                self.assertEqual(data["ingestion"]["oldest_queued_at"], CREATED)
                self.assertIsNone(data["ingestion"]["latest_ingested_at"])
                self.assertEqual(data["generated_at"], STAMP)
                self.assertEqual(db.reads, 1)

    def test_completed_before_read(self):
        db = ChangingSession(0)
        data = dashboard(db, None)
        self.assertEqual(data["event_count"], 1)
        self.assertEqual(data["ingestion"]["queued"], 0)
        self.assertIsNone(data["ingestion"]["oldest_queued_at"])
        self.assertEqual(data["ingestion"]["latest_event_at"], CREATED)
        self.assertEqual(data["ingestion"]["latest_ingested_at"], STAMP)
        self.assertEqual(data["severity_distribution"], {"high": 1, "low": 2})
        self.assertEqual(data["detection_count"], 3)
        self.assertEqual([j["id"] for j in data["recent_jobs"]], [UUID(int=1), UUID(int=2)])
        self.assertEqual(data["generated_at"], STAMP)
        self.assertEqual(db.reads, 1)

    def test_empty_outer_join_is_valid_zero(self):
        db = Mock()
        db.execute.return_value.all.return_value = [
            SimpleNamespace(
                events=0, open_cases=0, severity=None, amount=None, event_time=None,
                ingested_at=None, queued=0, oldest=None, snapshot_at=STAMP, job_id=None,
            )
        ]
        db.execute.return_value.one.return_value = (0, None)
        db.scalars.return_value.all.return_value = []
        data = dashboard(db, None)
        self.assertEqual(data["event_count"], 0)
        self.assertEqual(data["ingestion"]["queued"], 0)
        self.assertEqual(data["detection_count"], 0)
        self.assertEqual(data["recent_jobs"], [])
        self.assertEqual(data["severity_distribution"], {})

    def test_failed_read_is_not_zero(self):
        db = Mock()
        db.execute.side_effect = RuntimeError("synthetic unavailable")
        with self.assertRaisesRegex(RuntimeError, "synthetic unavailable"):
            dashboard(db, None)
