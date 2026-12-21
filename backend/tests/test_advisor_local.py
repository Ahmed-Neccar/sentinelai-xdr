import sqlite3
import unittest
from datetime import UTC, datetime, timedelta

from app.core.advisor import advise, plan
from app.core.lifecycle import FIELDS, restore, sweep

NOW = datetime(2026, 10, 10, tzinfo=UTC)


class LocalTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        for table in ("security_events", "event_archive"):
            self.run_sql(f"CREATE TABLE {table} ({FIELDS}, PRIMARY KEY(organization_id,id))")

    def run_sql(self, sql, args=()):
        if isinstance(args, dict):
            args = {k: str(v) if isinstance(v, datetime) else v for k, v in args.items()}
        return self.db.execute(sql, args)

    def seed(self, org, key, age, level="critical"):
        stamp = str(NOW - timedelta(days=age))
        self.run_sql(
            "INSERT INTO security_events "
            "(organization_id,id,ingested_at,event_time,severity,raw_payload) "
            "VALUES (?,?,?,?,?,?)",
            (org, key, stamp, stamp, level, "synthetic"),
        )

    def test_scope(self):
        self.seed("a", 1, 0.5)
        self.seed("b", 2, 0.5)
        self.seed("a", 3, 2)
        self.seed("a", 4, 0.5, "low")
        sql, args = plan("Son 24 saatteki kritik olayları göster", "a", NOW)
        self.assertEqual([r[0] for r in self.run_sql(sql, args)], [1])
        self.assertEqual(self.run_sql("SELECT count(*) FROM security_events").fetchone()[0], 4)

    def test_budget(self):
        for q in (
            "son 25 saat olayları göster",
            "son 24 saat olayları listele ilk 21",
            "son 1 saat olayları göster ilk 51",
            "son 1 saat olayları göster; DELETE",
            "son 1 saat olayları göster tenant=b",
            "x" * 161,
        ):
            with self.assertRaises(ValueError):
                plan(q, "a", NOW)

    def test_decisions(self):
        log = []
        for decision in ("review", "accept", "reject", "execute"):
            result = advise("new", "high", decision, log.append)
            self.assertEqual(result["execution"], "disabled")
            self.assertIn("high", result["summary"])
            self.assertIn("izolasyon", result["recommendation"])
        self.assertEqual([r["decision"] for r in log], ["review", "accept", "reject", "blocked"])

    def test_lifecycle(self):
        for i, days in enumerate((7, 8, 10, 11)):
            self.seed("a", i, days)
        self.seed("b", 1, 9)
        counts = sweep(self.run_sql, "a", NOW, 7, 3, 10, lock=False)
        self.assertEqual(counts, dict(archived=2, deleted=1, purged=0))
        self.assertFalse(restore(self.run_sql, "b", 1, NOW, 7, 3, lock=False))
        self.assertTrue(restore(self.run_sql, "a", 1, NOW, 7, 3, lock=False))
        self.assertEqual(
            self.run_sql(
                "SELECT raw_payload FROM security_events " "WHERE organization_id='a' AND id=1"
            ).fetchone(),
            ("synthetic",),
        )
        later = NOW + timedelta(days=1)
        self.assertFalse(restore(self.run_sql, "a", 2, later, 7, 3, lock=False))
        self.assertEqual(sweep(self.run_sql, "a", later, 7, 3, 10, lock=False)["purged"], 1)
        self.assertEqual(sweep(self.run_sql, "b", NOW, 5, 0, 10, lock=False)["deleted"], 1)

    def test_audit_failure(self):
        def unavailable(entry):
            raise RuntimeError("audit unavailable")

        with self.assertRaises(RuntimeError):
            advise("open", "low", "accept", unavailable)

    def test_restore_conflict_preserves_archive(self):
        self.seed("a", 1, 8)
        sweep(self.run_sql, "a", NOW, 7, 3, 1, lock=False)
        self.seed("a", 1, 1)
        self.db.commit()
        with self.assertRaises(sqlite3.IntegrityError), self.db:
            restore(self.run_sql, "a", 1, NOW, 7, 3, lock=False)
        self.assertEqual(self.run_sql("SELECT id FROM event_archive").fetchall(), [(1,)])

    def test_invalid_policy(self):
        for policy in ((True, 1), (0, 1), (5, -1), (1, 3651)):
            with self.assertRaises(ValueError):
                sweep(self.run_sql, "a", NOW, *policy, 10, lock=False)
