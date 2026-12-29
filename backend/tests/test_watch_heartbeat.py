"""Offline role pulses and delivery doubles only. HTTP success is independent."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from backend.app.core.metrics import HttpMetrics
from backend.app.workers.watch import check

NOW = 1_800_000_000


class WatchHeartbeat(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.send = Mock(return_value=True)

    def events(self, now):
        self.send.reset_mock()
        check(self.root, "synthetic", now, self.send)
        return [(c.args[0]["role"], c.args[0]["event"]) for c in self.send.call_args_list]

    def test_http_success_does_not_hide_worker_loss(self):
        metrics = HttpMetrics()
        metrics.observe("GET", "/ready", 200, 0.01)
        self.assertIn('route="/ready",status="200"} 1', metrics.render())
        self.assertNotIn('route="/ready"', HttpMetrics().render())
        (self.root / "scheduler").write_text(json.dumps(NOW))
        self.assertEqual(self.events(NOW), [("worker", "down")])
        (self.root / "worker").write_text(json.dumps(NOW + 0.5))
        self.assertEqual(self.events(NOW + 1), [("worker", "up")])
        self.assertEqual(self.events(NOW + 2), [])

    def test_boolean_is_not_a_timestamp(self):
        (self.root / "worker").write_text("true")
        (self.root / "scheduler").write_text("1")
        self.assertEqual(self.events(1), [("worker", "down")])

    def test_stale_boundary_and_recovery(self):
        (self.root / "worker").write_text(json.dumps(NOW))
        (self.root / "scheduler").write_text(json.dumps(NOW - 90))
        self.assertEqual(self.events(NOW), [])
        self.assertEqual(self.events(NOW + 1), [("scheduler", "down")])
        (self.root / "scheduler").write_text(json.dumps(NOW + 2))
        self.assertEqual(self.events(NOW + 2), [("scheduler", "up")])

    def test_malformed_pulse_cannot_clear_outage(self):
        for role, peer in (("worker", "scheduler"), ("scheduler", "worker")):
            (self.root / peer).write_text(json.dumps(NOW))
            path = self.root / role
            for raw in (
                b"", b"bad", b"\xff", b"null", b"true", b"NaN", b"Infinity",
                b'"1800000000"', b"1800000020", b"1_800_000_000", b"+1800000000",
                b"01800000000", b"1800000000" + b" " * 1024,
            ):
                with self.subTest(role=role, raw=raw[:16]):
                    path.unlink(missing_ok=True)
                    (self.root / f"{role}.json").unlink(missing_ok=True)
                    self.assertEqual(self.events(NOW), [(role, "down")])
                    path.write_bytes(raw)
                    self.assertEqual(self.events(NOW + 1), [])
                    state = json.loads((self.root / f"{role}.json").read_text())
                    self.assertEqual(state["event"], "down")
                    path.write_text(json.dumps(NOW + 2))
                    self.assertEqual(self.events(NOW + 2), [(role, "up")])
