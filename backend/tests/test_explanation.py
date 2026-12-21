import sqlite3
import unittest
from types import SimpleNamespace

from app.core.explanation import report


class ExplanationTests(unittest.TestCase):
    def setUp(self):
        self.actor = SimpleNamespace(is_active=True, roles=["analyst"], organization_id=1)
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript("""
        CREATE TABLE detections(id,organization_id,severity,rule_id,detector_kind);
        CREATE TABLE detection_evidence(detection_id,organization_id,event_id);
        CREATE TABLE security_events(id,organization_id,event_time,event_type,host_id,severity);
        INSERT INTO detections VALUES(1,1,'high','R1','rule'),(2,2,'low','R2','rule');
        INSERT INTO detection_evidence VALUES(1,1,1),(1,1,2),(1,1,3),(1,2,4),(2,2,3);
        INSERT INTO security_events VALUES(1,1,20,'login','A','low'),(2,1,10,'scan','B','high'),
            (3,2,1,'private','X','low'),(4,1,2,'private','Y','low');
        """)
        self.fetch = lambda sql, params: db.execute(sql, params).fetchall()

    def test_limits(self):
        for options in [dict(limit=33), dict(version="remote"), dict(budget=-1),
                        dict(language="xx")]:
            with self.assertRaises(ValueError):
                report(self.actor, 1, None, **options)
        result = report(self.actor, 1, self.fetch, limit=1)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["timeline"]), 1)
        self.assertEqual(result["cost_cents"], 0)

    def test_access(self):
        for key in (2, 99):
            result = report(self.actor, key, self.fetch)
            self.assertTrue(result["abstained"])
            self.assertEqual(result["timeline"], [])
        self.actor.roles = ["ingestion_service"]
        with self.assertRaises(PermissionError):
            report(self.actor, 1, None)

    def test_localization(self):
        for lang, word, advice in [("en", "linked", "Prioritize"), ("tr", "alarmı", "öncelikli")]:
            rows = report(self.actor, 1, self.fetch, lang)["timeline"]
            self.assertEqual([(r["event_id"], r["device"]) for r in rows], [("2","B"), ("1","A")])
            self.assertIn(word, rows[0]["explanation"])
            self.assertIn(advice, rows[0]["risk"])
            old = report(self.actor, 1, self.fetch, lang, "local-v1")
            self.assertNotIn(advice, old["timeline"][0]["risk"])
