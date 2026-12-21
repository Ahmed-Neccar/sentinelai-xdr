"""Offline commercial checks. Run python -m unittest scripts.test_c4_local."""
import runpy
import sqlite3
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import MagicMock, patch


def load_sensor(root):
    deps = ("httpx", "cryptography.hazmat.primitives",
            "cryptography.hazmat.primitives.asymmetric.ed25519", "scapy.all")
    with patch.object(sys, "path", [str(root), *sys.path]), patch.dict(
        sys.modules, {name: MagicMock() for name in deps}
    ):
        for name in ("live_sensor", "response_actions", "windows_security"):
            sys.modules.pop(name, None)
        sys.modules["httpx"].HTTPError = OSError
        import live_sensor
        return live_sensor


MATRIX = {
    ("Windows", "0.4.0"): ("flow", "windows_security"),
    ("Linux", "0.4.0"): ("flow",),
}


class LocalChecks(unittest.TestCase):
    def test_package(self):
        import shutil
        for (system, version), connectors in MATRIX.items():
            with self.subTest(system=system), TemporaryDirectory() as tmp:
                root = Path(tmp) / "app"
                root.mkdir()
                state = Path(tmp) / "state"
                state.write_text("lab")
                for name in ("live_sensor.py", "response_actions.py", "windows_security.py",
                             "requirements.lock"):
                    shutil.copyfile(Path("sensor") / name, root / name)
                sensor = load_sensor(root)
                self.assertEqual(sensor.SENSOR_VERSION, version)
                self.assertEqual(Path(sensor.__file__).parent.resolve(), root.resolve())
                check = sensor.capture_prerequisite_problem
                self.assertIsNone(check(system, lambda _: "tcpdump"))
                self.assertEqual(bool(check(system, lambda _: None)), system == "Linux")
                if "windows_security" in connectors:
                    self.assertTrue(callable(sensor.WindowsSecurityLog.poll))
                for file in root.iterdir():
                    if file.is_file():
                        file.unlink()
                self.assertFalse((root / "live_sensor.py").exists())
                self.assertEqual(state.read_text(), "lab")

    def test_load(self):
        sensor = load_sensor("sensor")
        with TemporaryDirectory() as tmp:
            db = sqlite3.connect(":memory:")
            self.addCleanup(db.close)
            db.execute("create table events(id text primary key, host integer, tick integer)")
            db.execute("create index lookup on events(host,tick)")
            api = MagicMock()

            def accept(path, payload):
                events = payload["events"]
                db.executemany("insert into events values(:dedup_key,:host,:tick)", events)
                return {"accepted": len(events)}

            api.post.side_effect = accept
            spool = Path(tmp)
            seq = 0
            for tick in range(2100):
                rate = 20 if tick < 1800 else 100
                batch = [dict(dedup_key=f"lab-{i}", host=i % 100, tick=tick)
                         for i in range(seq, seq + rate)]
                sensor.spool_events(spool, batch)
                self.assertEqual(sensor.replay_spool(api, "lab", spool, 100), rate)
                seq += rate
            self.assertEqual({r[0] for r in db.execute("select id from events")},
                             {f"lab-{i}" for i in range(66000)})
            times = []
            for host in range(100):
                start = perf_counter()
                rows = db.execute("select id from events where host=? order by tick desc",
                                  (host,)).fetchall()
                times.append(perf_counter() - start)
                self.assertEqual(rows, [(f"lab-{i}",) for i in reversed(range(host, 66000, 100))])
            print("SQLite p95 ms", round(sorted(times)[94]*1000, 3))
            self.assertLess(sorted(times)[94], 2)

    def test_evidence(self):
        from types import SimpleNamespace
        with patch.object(sys, "path", ["backend", *sys.path]):
            from app.detection.ml.review_simulation import review_evidence
        events = [dict(id=i, organization_id=1, src_ip="192.0.2.7", raw="private-marker",
                       label="private-marker", event_type=kind)
                  for i, kind in enumerate(["auth.failure", "net.conn", "auth.failure"], 1)]
        actor = SimpleNamespace(id=2, organization_id=1, human=True, role="analyst")
        result = review_evidence(events, actor, 1)
        self.assertEqual(result["status"], "proposed")
        row, = result["evidence"]
        self.assertEqual(row["event_ids"], ["1", "2", "3"])
        self.assertEqual(row["features"]["auth_failure_count"], 2)
        self.assertEqual(row["features"]["conn_count"], 1)
        for marker in ("192.0.2.7", "private-marker"):
            self.assertNotIn(marker, str(result))
        with self.assertRaises(PermissionError):
            review_evidence(events, actor, 1, "approved")
        actor.role = "admin"
        for decision in ("approved", "rejected"):
            self.assertEqual(review_evidence(events, actor, 1, decision)["status"], decision)
            with self.assertRaises(PermissionError):
                review_evidence(events, actor, 2, decision)
        actor.human = False
        with self.assertRaises(PermissionError):
            review_evidence(events, actor, 1, "approved")
        actor.organization_id = 2
        with self.assertRaises(PermissionError):
            review_evidence(events, actor, 1)
