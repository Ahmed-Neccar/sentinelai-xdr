"""Verify durable delivery across an interrupted multi-request replay."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_commercial_queue import FakeApi, sensor


class ReplayRestart(unittest.TestCase):
    def test_disconnect_inside_file_then_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run([sys.executable, __file__, folder], check=True)
            api = FakeApi()
            api.fail = False
            self.assertEqual(sensor.replay_spool(api, "new", root, 2), 3)
            self.assertEqual([row["dedup_key"] for row in api.sent], ["a", "b", "c"])
            self.assertEqual(list(root.iterdir()), [])


if __name__ == "__main__":
    class Disconnect(FakeApi):
        def post(self, path, payload):
            self.fail = bool(self.sent)
            return super().post(path, payload)

    spool = Path(sys.argv[1])
    sensor.spool_events(spool, [{"dedup_key": key} for key in "abc"])
    client = Disconnect()
    if sensor.replay_spool(client, "old", spool, 2) != 2 or len(client.sent) != 2:
        raise RuntimeError("expected one successful request before disconnect")
