import json
import unittest
from pathlib import Path

from scripts.c4_load import PROFILES, measure


class LoadTests(unittest.TestCase):
    def test_profiles(self):
        reports = {}
        for task, (devices, eps) in PROFILES.items():
            with self.subTest(task=task):
                r = reports[task] = measure(devices, eps)
                self.assertEqual(r["observed_devices"], devices)
                self.assertEqual(r["unique"], eps * 3)
                self.assertEqual(r["lost"] + r["duplicates"] + r["invalid"], 0)
                self.assertGreater(r["p95_batch_completion_ms"], 0)
                self.assertLessEqual(r["effective_eps"], eps)
                self.assertGreater(r["raw_GB_day"], 0)
                self.assertGreater(r["projected_cores_at_70pct"], 0)
        self.assertEqual(len(reports), 3)

    def test_drop_and_duplicate(self):
        def sink(row, index):
            if index == 1:
                return None
            if index == 3:
                row["dedup_key"] = str(int(row["dedup_key"]) - 1)
            return row

        report = measure(1, 300, 1, sink)
        self.assertEqual((report["lost"], report["duplicates"]), (200, 100))
