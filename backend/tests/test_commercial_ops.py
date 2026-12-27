import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from backend.app.core.packages import DEFAULT, packages
from backend.app.workers.watch import check, enqueue, pulse


class CommercialOps(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_watch(self):
        calls = []

        def send(msg):
            calls.append(msg)
            if len(calls) == 1:
                raise OSError()
            return enqueue(self.root, msg)

        with patch.dict(os.environ, SENTINEL_WATCH_DIR=str(self.root)):
            with patch("time.time", return_value=100):
                pulse("worker")
                pulse("scheduler")
            check(self.root, "duty", 190, send)
            self.assertFalse(calls)
            with patch("time.time", return_value=191):
                pulse("worker")
            for now in [191, 200, 201, 220, 231]:
                check(self.root, "duty", now, send, repeat=30)
            self.assertEqual(len(calls), 3)
            self.assertEqual(calls[0]["id"], calls[1]["id"])
            self.assertEqual(calls[2]["role"], "scheduler")
            self.assertEqual(len(list(self.root.glob("oncall-*"))), 2)
            with patch("time.time", return_value=232):
                pulse("scheduler")
            check(self.root, "duty", 232, send)
            self.assertEqual(calls[-1]["event"], "up")
            check(self.root, "duty", 323, send)
            self.assertEqual({m["role"] for m in calls[-2:]}, {"worker", "scheduler"})

    def test_limits(self):
        for n in [0, -1, True, 1.5]:
            self.assertRaises(ValueError, packages, n)
        for n, expected in [
            (1, ["Starter"]),
            (50, ["Starter"]),
            (51, ["Professional"]),
            (499, ["Professional"]),
            (500, ["Professional", "Enterprise"]),
            (501, ["Enterprise"]),
            (100000, ["Enterprise"]),
        ]:
            self.assertEqual(list(packages(n)), expected)

    def test_matrix(self):
        path = self.root / "matrix.json"
        with patch.dict(os.environ, SENTINEL_FEATURE_MATRIX=str(path)):
            path.write_text(json.dumps(dict(DEFAULT, Starter=["events"])))
            self.assertEqual(packages(50), {"Starter": ["events"]})
            path.write_text("{}")
            self.assertRaises(ValueError, packages, 50)

    def test_recommended_boundary(self):
        self.assertEqual(list(packages(499, recommended_only=True)), ["Professional"])
        self.assertEqual(list(packages(500, recommended_only=True)), ["Professional"])
        self.assertEqual(list(packages(501, recommended_only=True)), ["Enterprise"])
