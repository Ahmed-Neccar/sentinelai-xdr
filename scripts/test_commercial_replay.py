import sys
import unittest
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch


class CommercialReplay(unittest.TestCase):
    def test_backlog(self):
        imports = ("httpx", "cryptography.hazmat.primitives",
                   "cryptography.hazmat.primitives.asymmetric.ed25519", "scapy.all")
        with patch.object(sys, "path", ["sensor", *sys.path]), patch.dict(
            sys.modules, {name: MagicMock() for name in imports}
        ):
            sys.modules["httpx"].HTTPError = OSError
            import live_sensor as sensor

        received = []
        api = MagicMock()
        api.post.side_effect = RuntimeError("offline")
        with TemporaryDirectory() as directory:
            spool = Path(directory)
            expected = []
            for group in range(5):
                events = [{"dedup_key": f"{group}-{i}"} for i in range(11)]
                expected.extend(e["dedup_key"] for e in events)
                sensor.spool_events(spool, events)
                self.assertEqual(sensor.replay_spool(api, "lab", spool, 4), 0)
                self.assertEqual(len(list(spool.glob("*.json"))), group + 1)

            def accept(path, payload):
                received.extend(e["dedup_key"] for e in payload["events"])
                return {"accepted": len(payload["events"])}

            api.post.side_effect = accept
            self.assertEqual(sensor.replay_spool(api, "lab", spool, 4), 55)
            self.assertEqual(sensor.replay_spool(api, "lab", spool, 4), 0)
            self.assertEqual(Counter(received), Counter(expected))
            self.assertFalse(list(spool.iterdir()))
