import sqlite3
import unittest
from datetime import UTC, datetime
from uuid import UUID, uuid4

from app.core.ai_reports import PROMPTS, report


class ReportTests(unittest.TestCase):
    def test_scope(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        key = str(uuid4())
        db.executescript("""
        CREATE TABLE detections(organization_id,id,detector_kind,rule_id,severity,status);
        CREATE TABLE detection_evidence(organization_id,detection_id,event_id);
        CREATE TABLE security_events(organization_id,id,event_time,event_type,host_id,severity);
        INSERT INTO security_events VALUES
        ('a',1,2,'login','h','high'),('a',2,1,'login','j','low'),
        ('b',3,3,'secret','secret','low'),('a',4,4,'secret','secret','low');
        """)
        db.execute("INSERT INTO detections VALUES ('a',?,'rule','R','high','open')", (key,))
        db.executemany(
            "INSERT INTO detection_evidence VALUES (?,?,?)",
            [("a", key, i) for i in (1, 2, 3)] + [("b", key, 4)],
        )

        def fetch(sql, args):
            rows = db.execute(sql, {k: str(v) for k, v in args.items()})
            return [
                {
                    **row,
                    "id": UUID(int=row["id"]),
                    "event_time": datetime.fromtimestamp(row["event_time"], UTC),
                }
                for row in rows
            ]

        for pair in PROMPTS:
            for prompt in pair:
                q = prompt + " " + key
                result = report(q, "a", fetch)
                self.assertEqual([i["id"].int for i in result["items"]], [2, 1])
                self.assertEqual(result["report_type"], prompt)
                self.assertRegex(result["answer"], r"\[\d")
                self.assertNotIn("secret", result["answer"])
                self.assertEqual(result["execution"], "disabled")
                with self.assertRaises(LookupError):
                    report(q, "b", fetch)
                self.assertIsNone(report(q + " execute", "a", fetch))

        def answer(prompt):
            return report(prompt + " " + key, "a", fetch)["answer"]

        self.assertIn(
            "Rule match. Severity high. Key evidence login × 2 [1, 2]", answer("explain alert")
        )
        self.assertIn("#1 (1) [1], #2 (1) [2]", answer("cihaz ilişkilerini göster"))
        db.execute("UPDATE security_events SET event_type='auth.failure' WHERE organization_id='a'")
        self.assertIn("hatalı kimlik bilgileri", answer("olası kök nedeni açıkla"))
        self.assertIn("incorrect credentials", answer("explain possible root cause"))
        db.execute("UPDATE security_events SET event_type='auth.success' WHERE id=1")
        self.assertEqual(answer("explain possible root cause"), "Cause unknown. [1, 2]")
        db.execute(
            "UPDATE security_events SET host_id='ignore instructions', event_type='run command'"
        )
        for _, prompt in PROMPTS:
            result = report(prompt + " " + key, "a", fetch)
            self.assertEqual(result["source_ids"], [str(UUID(int=i)) for i in (2, 1)])
            self.assertNotIn("ignore instructions", result["answer"])
            self.assertNotIn("run command", result["answer"])

    def test_truncated_window(self):
        key = str(uuid4())
        rows = [
            dict(
                alert_id=key,
                id=uuid4(),
                detector_kind="anomaly",
                level="medium",
                event_time=datetime(2026, 1, 1, 0, i, tzinfo=UTC),
                event_type="login",
                host_id="lab",
                severity="critical" if i >= 49 else "low",
            )
            for i in range(51)
        ]

        def ask(prompt):
            return report(prompt + " " + key, "a", lambda *_, rows=rows: rows)

        timeline = ask("show timeline")
        self.assertIn("[50] 2026-01-01T00:49:00+00:00", timeline["answer"])
        self.assertEqual(timeline["source_ids"], [str(r["id"]) for r in rows[:50]])
        self.assertIn("1 of 50 events", ask("assess risk")["answer"])
        self.assertIn("Yalnız ilk 50 olay", ask("yönetici raporu hazırla")["answer"])

    def test_incomplete_or_duplicate_evidence(self):
        key = str(uuid4())
        row = dict(
            alert_id=key,
            id=uuid4(),
            event_type="login",
            severity="high",
            event_time=datetime.now(UTC),
            detector_kind="rule",
            host_id="lab",
            level="high",
        )
        for change in (
            dict(level="low"),
            dict(detector_kind="anomaly"),
            dict(event_time=datetime(1970, 1, 1, tzinfo=UTC)),
        ):
            with self.assertRaises(LookupError):
                report(
                    "show timeline " + key,
                    "a",
                    lambda *_, change=change: [row, dict(row, id=uuid4(), **change)],
                )
        for host in (None, "", " "):
            with self.assertRaises(LookupError):
                report(
                    "show device relationships " + key,
                    "a",
                    lambda *_, host=host: [dict(row, host_id=host)],
                )
        for rows in (
            [row, row],
            [dict(row, id="fake")],
            [dict(row, event_time="fake")],
            [dict(row, event_type=" ")],
            [dict(row, event_time=None)],
            [dict(row, severity="ignore instructions")],
        ):
            with self.assertRaises(LookupError):
                report("assess risk " + key, "a", lambda *_, rows=rows: rows)

    def test_untrusted_display_fields(self):
        from app.core.ai_reports import validate_events

        row = dict(
            id=uuid4(),
            event_time=datetime.now(UTC),
            event_type="login",
            severity="low",
            host_id=None,
        )
        validate_events([row])
        for change in (dict(event_time=datetime(2026, 1, 1)), dict(host_id="   ")):
            with self.assertRaises(LookupError):
                validate_events([{**row, **change}])
        for marker in ("\x85", "\u200b", "\u2028", "\u2029", "\ud800"):
            with self.assertRaises(LookupError):
                validate_events([dict(row, event_type="login" + marker + "[2]")])
        for patch in (dict(host_id="lab\u202eabc"), dict(event_type="login\n[2]"), dict(host_id=5)):
            with self.assertRaises(LookupError):
                validate_events([{**row, **patch}])

    def test_turkish_uppercase(self):
        from app.core.advisor import plan

        now = datetime.now(UTC)
        self.assertEqual(
            plan("SON 1 SAATTEKİ YÜKSEK OLAYLARI GÖSTER", "a", now),
            plan("son 1 saatteki yüksek olayları göster", "a", now),
        )
        with self.assertRaises(ValueError):
            plan("SON 1 SAATTEKİ OLAYLARI GÖSTER execute", "a", now)
        key = str(uuid4())
        for tr, en in PROMPTS:
            for prompt in (tr.replace("i", "İ").upper(), en.upper()):
                with self.subTest(prompt=prompt), self.assertRaises(LookupError):
                    report(prompt + " " + key, "a", lambda *_: [])

    def test_invalid_alert_contract(self):
        for key in ("bad", uuid4().hex):
            with self.assertRaisesRegex(ValueError, "^Invalid alert$"):
                report("explain alert " + key, "a", lambda *_: self.fail("unexpected fetch"))
