"""Measure a bounded local workload without opening a capture interface."""
import json
import socket
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from test_commercial_queue import sensor


@unittest.skipUnless(sys.platform in {"win32", "linux", "darwin"}, "supported hosts")
class Usage(unittest.TestCase):
    def test_process_and_payload_counters(self):
        tx, rx = socket.socketpair()
        with TemporaryDirectory() as folder, tx, rx, rx.makefile("rb") as data:
            root = Path(folder)
            meter = sensor.ResourceWindow()
            payload = json.dumps({"events": [{"id": 1}]}).encode()
            (root / "batch").write_bytes(payload)
            for retry in (False, True):
                tx.sendall(payload)
                received = data.read(len(payload))
                self.assertEqual(received, payload)
                meter.record(len(received), 1, retry)
            report = meter.report(root, sensor.peak_memory_bytes())
            self.assertGreater(report["peak_bytes"], 0)
            self.assertGreaterEqual(report["cpu_percent"], 0)
            self.assertGreater(report["bytes_per_second"], 0)
            self.assertEqual(report["disk_bytes"], len(payload))
            self.assertEqual((report["batches"], report["retries"]), (2, 1))
