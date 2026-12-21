"""Offline tests with import-only doubles for optional capture and transport packages."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sensor_dir = Path(__file__).resolve().parents[1]
modules = {name: MagicMock() for name in (
    "scapy.all", "httpx", "cryptography.hazmat.primitives",
    "cryptography.hazmat.primitives.asymmetric.ed25519")}
modules["httpx"].HTTPError = ConnectionError
with patch.dict(sys.modules, modules), patch.object(sys, 'path', [str(sensor_dir), str(sensor_dir / 'tests'), *sys.path]):
    import live_sensor as sensor
    from test_spool_replay import SpoolReplayTests, BackoffTests, FakeApi


class Restart(unittest.TestCase):
    def test_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            old = sensor.spool_events(root, [{"id": 0}])
            os.utime(old, (1000000000, 1000000000))
            subprocess.run([sys.executable, __file__, folder], check=True)
            self.assertFalse(old.exists())
            api = FakeApi()
            api.fail = False
            self.assertEqual(sensor.replay_spool(api, "new", root, 2), 5)
            self.assertEqual(api.sent, [{"id": i} for i in range(5)])
            self.assertEqual(list(root.iterdir()), [])

    def test_capacity(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(sensor, "SPOOL_MAX_BYTES", 64):
            saved = sensor.spool_events(Path(folder), [{"id": 1}])
            with self.assertRaises(ValueError):
                sensor.spool_events(Path(folder), [{"pad": "x"*65}])
            self.assertTrue(saved.exists())


if __name__ == "__main__":
    if len(sys.argv) == 2 and Path(sys.argv[1]).is_dir():
        sensor.spool_events(Path(sys.argv[1]), [{"id": i} for i in range(5)])
    else:
        unittest.main()
