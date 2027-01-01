"""Only temporary spools. No transport, capture, controller or credential implementation."""
import importlib.util
import json
import multiprocessing
import queue
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

SRC = Path(__file__).resolve().parents[2] / "sensor/live_sensor.py"


def fixture():
    deps = {name: MagicMock() for name in (
        "scapy.all", "httpx", "cryptography.hazmat.primitives",
        "cryptography.hazmat.primitives.asymmetric.ed25519", "response_actions", "windows_security")}
    deps["httpx"].HTTPError = ConnectionError
    with patch.dict(sys.modules, deps):
        spec = importlib.util.spec_from_file_location("offline_spool", SRC)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


def disconnected(directory):
    sensor = fixture()
    api = Mock()
    api.post.side_effect = ConnectionError("synthetic offline")
    if sensor.replay_spool(api, "synthetic", directory, 2) != 0 or api.post.call_count != 1:
        raise AssertionError("unexpected offline result")


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.sensor = fixture()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.rows = [dict(dedup_key=str(i), host_id="lab", value=i) for i in range(5)]
        self.path = self.sensor.spool_events(self.root, self.rows)
        self.original = self.path.read_bytes()
        self.api = Mock()

    def check_retry(self):
        self.api.post.assert_not_called()
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(self.sensor.replay_spool(self.api, "synthetic", self.root, 2), 5)
        self.assertEqual([r for c in self.api.post.call_args_list for r in c.args[1]["events"]],
                         self.rows)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_invalid_size_preserves_bytes_and_sends_nothing(self):
        for i, bad in enumerate((-1, 0, True, False, 101, 1.5, "2", None)):
            with self.subTest(size=bad):
                folder = self.root / str(i)
                p = self.sensor.spool_events(folder, self.rows)
                api = Mock()
                with self.assertRaises(ValueError):
                    self.sensor.replay_spool(api, "synthetic", folder, bad)
                api.post.assert_not_called()
                self.assertEqual(p.read_bytes(), self.original)
                self.assertEqual(self.sensor.replay_spool(api, "synthetic", folder, 2), 5)
                self.assertEqual([r for c in api.post.call_args_list for r in c.args[1]["events"]],
                                 self.rows)
                self.assertEqual(list(folder.iterdir()), [])

    def test_invalid_drain_rejected_before_consuming_pending(self):
        for size in (-1, 0, True, 101, 2.5):
            # Stop an unguarded drain before it can loop, even on older revisions.
            with self.subTest(size=size), patch.object(
                self.sensor, "spool_events", side_effect=AssertionError("unexpected write")
            ):
                pending = queue.SimpleQueue()
                pending.put(self.rows[0])
                with self.assertRaises(ValueError):
                    self.sensor.persist_pending(self.root, [], pending, size)
                self.assertEqual(pending.get_nowait(), self.rows[0])

    def test_transient_read_stops_in_order_without_quarantine(self):
        later = self.sensor.spool_events(self.root, [dict(dedup_key="later")])
        original = Path.read_text

        def flaky(p, *args, **kwargs):
            if p == self.path:
                raise OSError("synthetic, retryable")
            return original(p, *args, **kwargs)

        with patch.object(Path, "read_text", flaky):
            self.assertEqual(self.sensor.replay_spool(self.api, "synthetic", self.root, 1), 0)
        self.api.post.assert_not_called()
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(set(self.root.iterdir()), {self.path, later})
        self.assertEqual(self.sensor.replay_spool(self.api, "synthetic", self.root, 100), 6)
        self.assertEqual([r["dedup_key"] for c in self.api.post.call_args_list
                          for r in c.args[1]["events"]], ["0", "1", "2", "3", "4", "later"])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_bad_json_kept_separately(self):
        self.path.write_text("{", encoding="utf-8")
        self.assertEqual(self.sensor.replay_spool(self.api, "synthetic", self.root, 1), 0)
        self.api.post.assert_not_called()
        self.assertEqual(self.path.with_name("bad-" + self.path.name).read_text(), "{")

    def test_three_fresh_processes_and_final_retry(self):
        for _ in range(3):
            worker = multiprocessing.get_context("spawn").Process(target=disconnected, args=(self.root,))
            worker.start()
            worker.join(15)
            if worker.is_alive():
                worker.terminate()
                worker.join()
                self.fail("fixture stalled")
            self.assertEqual(worker.exitcode, 0)
            self.assertEqual(self.path.read_bytes(), self.original)
            self.assertEqual(json.loads(self.original), self.rows)
        self.check_retry()
