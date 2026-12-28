"""CR-04: disposable spool loss visibility and capacity errors, no capture."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import live_sensor as sensor  # noqa: E402


def records(*keys):
    return [{"dedup_key": key} for key in keys]


def stored_keys(root):
    return {
        item["dedup_key"]
        for path in root.glob("unsent-*.json")
        for item in json.loads(path.read_text(encoding="utf-8"))
    }


class SpoolLossAccounting(unittest.TestCase):
    def test_partial_eviction_reports_confirmed_drop_when_next_unlink_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            root, other = Path(folder) / "a", Path(folder) / "b"
            oldest = sensor.spool_events(root, records("a1", "a2"))
            blocked = sensor.spool_events(root, records("a3"))
            foreign = sensor.spool_events(other, records("b1"))
            original_unlink = Path.unlink
            notice = io.StringIO()

            def unlink(path, *args, **kwargs):
                if path == blocked:
                    raise PermissionError("synthetic second eviction denied")
                return original_unlink(path, *args, **kwargs)

            with patch.object(sensor, "SPOOL_MAX_FILES", 1), patch.object(
                Path, "unlink", unlink
            ), contextlib.redirect_stderr(notice):
                with self.assertRaises(PermissionError):
                    sensor.spool_events(root, records("a4", "a5"))

            # First deletion really happened; the failed deletion and the newly saved
            # replacement remain pending. No ACK was attempted, and tenant B is untouched.
            self.assertFalse(oldest.exists())
            self.assertEqual(stored_keys(root), {"a3", "a4", "a5"})
            self.assertTrue(foreign.exists())
            self.assertEqual(stored_keys(other), {"b1"})
            self.assertEqual(len(list(root.glob("unsent-*.json"))), 2)
            self.assertEqual(5, len(stored_keys(root)) + 2)  # generated = pending + lost
            self.assertIn("dropped the 1 oldest batch(es)", notice.getvalue())

    def test_unknown_file_size_must_not_return_a_false_capacity_success(self):
        with tempfile.TemporaryDirectory() as folder:
            root, other = Path(folder) / "a", Path(folder) / "b"
            old = sensor.spool_events(root, records("a1"))
            sensor.spool_events(other, records("b1"))
            incoming = records("a2")
            budget = old.stat().st_size + len(json.dumps(incoming, indent=2).encode()) - 1
            original_stat = Path.stat
            calls = 0

            def stat(path, *args, **kwargs):
                nonlocal calls
                if path == old:
                    calls += 1
                    if calls == 2:
                        # Scan for retention succeeded, later byte-count read failed.
                        raise OSError("synthetic spool size unavailable")
                return original_stat(path, *args, **kwargs)

            with patch.object(sensor, "SPOOL_MAX_BYTES", budget), patch.object(Path, "stat", stat):
                with self.assertRaises(OSError):
                    sensor.spool_events(root, incoming)

            self.assertEqual(calls, 2)
            self.assertTrue(old.exists())  # do not evict using an invented size
            self.assertEqual(stored_keys(root), {"a1", "a2"})
            self.assertEqual(stored_keys(other), {"b1"})
            self.assertGreater(sum(p.stat().st_size for p in root.glob("unsent-*.json")), budget)

    def test_expiry_inclusive_and_fifo_capacity_with_separate_spools(self):
        with tempfile.TemporaryDirectory() as folder:
            root, other = Path(folder) / "a", Path(folder) / "b"
            now = datetime(2026, 12, 28, 20, tzinfo=UTC).timestamp()
            expired = sensor.spool_events(root, records("a1"))
            boundary = sensor.spool_events(root, records("a2", "a3"))
            keep = sensor.spool_events(root, records("a4"))
            sensor.spool_events(other, records("b1"))
            cutoff = now - sensor.SPOOL_MAX_AGE_SECONDS
            for path, stamp in ((expired, cutoff - 1), (boundary, cutoff), (keep, cutoff + 1)):
                os.utime(path, (stamp, stamp))
            notice = io.StringIO()
            with patch.object(sensor.time, "time", return_value=now), contextlib.redirect_stderr(
                notice
            ):
                self.assertEqual(sensor._spool_files(root), [keep])
            self.assertEqual(notice.getvalue().count("Expired offline batch removed."), 2)
            self.assertEqual(stored_keys(root), {"a4"})
            self.assertEqual(stored_keys(other), {"b1"})
            # A one-file bound then evicts the oldest only after the new file is complete.
            with patch.object(sensor.time, "time", return_value=now), patch.object(
                sensor, "SPOOL_MAX_FILES", 1
            ), contextlib.redirect_stderr(notice):
                newest = sensor.spool_events(root, records("a5", "a6"))
            self.assertEqual(list(root.glob("unsent-*.json")), [newest])
            self.assertEqual(stored_keys(root), {"a5", "a6"})
            self.assertIn("dropped the 1 oldest batch(es)", notice.getvalue())
            self.assertEqual(6, len(stored_keys(root)) + 4)  # 3 expired + 1 evicted
            self.assertEqual(stored_keys(other), {"b1"})


if __name__ == "__main__":
    unittest.main()
