"""Offline persisted checker state only. No worker, broker or real delivery."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from backend.app.workers.watch import check

NOW = 1_800_000_000
STATE = dict(event="down", id="a" * 32, failures=1, due=NOW - 10)


class WatchState(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root / "worker.json"
        self.send = Mock(return_value=True)

    def events(self, now=NOW):
        self.send.reset_mock()
        check(self.root, "synthetic", now, self.send)
        return [(c.args[0]["role"], c.args[0]["event"]) for c in self.send.call_args_list]

    def test_corrupt_first_role_does_not_block_second_outage(self):
        self.state.write_bytes(b'{"private-fixture":')
        (self.root / "worker").write_text(str(NOW - 91))
        with self.assertLogs(level="WARNING") as logs:
            self.assertEqual(self.events(), [("worker", "down"), ("scheduler", "down")])
        self.assertIn("worker", str(logs.output))
        self.assertNotIn("private-fixture", str(logs.output))
        self.assertEqual(self.events(NOW + 1), [])

    def test_incomplete_down_is_not_proof_of_recovery(self):
        (self.root / "worker").write_text(str(NOW))
        self.state.write_text('{"event":"down"}')
        with self.assertLogs(level="WARNING"):
            self.assertEqual(self.events(), [("scheduler", "down")])

    def test_bad_state_cannot_suppress_or_supply_an_alert(self):
        (self.root / "scheduler").write_text(str(NOW))
        for raw in (
            b"null", b"[]", b"\xff", b"{" * 1500,
            json.dumps(dict(STATE, due=float("inf"))).encode(),
            json.dumps(dict(STATE, failures=True)).encode(),
            json.dumps(dict(STATE, id="invalid")).encode(),
            json.dumps(dict(STATE, due="soon")).encode(),
        ):
            with self.subTest(raw=raw[:16]):
                self.state.write_bytes(raw)
                with self.assertLogs(level="WARNING"):
                    self.assertEqual(self.events(), [("worker", "down")])
                self.assertRegex(self.send.call_args.args[0]["id"], r"^[0-9a-f]{32}$")
                self.assertNotEqual(self.send.call_args.args[0]["id"], STATE["id"])

    def test_overdue_retry_keeps_id_and_backoff_then_recovers(self):
        (self.root / "scheduler").write_text(str(NOW))
        self.state.write_text(json.dumps(STATE))
        self.send.return_value = False
        self.assertEqual(self.events(), [("worker", "down")])
        self.assertEqual(self.send.call_args.args[0]["id"], STATE["id"])
        self.assertEqual(self.events(NOW + 19), [])
        self.send.return_value = True
        self.assertEqual(self.events(NOW + 20), [("worker", "down")])
        self.assertEqual(self.send.call_args.args[0]["id"], STATE["id"])
        (self.root / "worker").write_text(str(NOW + 21))
        self.assertEqual(self.events(NOW + 21), [("worker", "up")])
        self.assertFalse(self.state.exists())
        self.assertEqual(self.events(NOW + 22), [])
