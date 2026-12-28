import ast
import asyncio
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace as Obj
from unittest.mock import MagicMock, AsyncMock, patch, call
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from test_commercial_queue import sensor, sensor_dir
import sys
sys.path.insert(0, str(sensor_dir))
from linux import package_lab as lab
with patch.dict(sys.modules, live_sensor=sensor):
    from test_linux_prerequisites import LinuxPrerequisiteTests


class Commercial(unittest.TestCase):
    def test_policy(self):
        # Exercise route bodies without starting the application or connecting to a DB.
        tree = ast.parse((Path(__file__).resolve().parents[2] / "backend/app/api/v1/ingest.py").read_text(encoding="utf8"))
        names = {"DeliveryPolicy", "assign_policy", "connection_state", "live_capture_heartbeat",
                 "list_registered_sensors"}
        tree.body = [n for n in tree.body if getattr(n, "name", "") in names]
        for node in tree.body:
            node.decorator_list = []
        import __future__
        env = dict(globals(), select=MagicMock(), SensorRegistration=MagicMock(), User=MagicMock(),
                   DataSource=MagicMock(), IngestionJob=MagicMock(), _assert_live_session_access=MagicMock(),
                   _verify_registered_sensor_request=AsyncMock(), _pending_response_actions=MagicMock(),
                   write_audit=MagicMock())
        exec(compile(tree, "ingest", "exec", flags=__future__.annotations.compiler_flag), env)
        db = MagicMock()
        now = datetime.now(UTC)
        dev = Obj(sensor_id=uuid4(), status="active", data_source_id=1, last_seen_at=now,
                  public_key=None, enrolled_at=now, revoked_at=None)
        src = Obj(config={"sensor_version": "1.2"}, name="lab")
        db.scalar.return_value = dev
        db.get.return_value = src
        policy = env["DeliveryPolicy"]
        with self.assertRaises(ValidationError):
            policy(batch_size=101, flush_seconds=1)
        value = env["assign_policy"](dev.sensor_id, policy(batch_size=7, flush_seconds=2), db, Obj(id=uuid4()))
        db.execute.return_value.all.return_value = [(dev, "lab", src)]
        row = env["list_registered_sensors"](db, None)[0]
        self.assertEqual((row["connection"], row["sensor_version"]), ("offline", "1.2"))
        self.assertFalse(row["identity_verified"])
        # A recent receipt only identifies a connected sensor when its key is pinned.
        dev.public_key = "synthetic-pinned-key"
        self.assertEqual(env["connection_state"](dev, now), "online")
        self.assertEqual(env["connection_state"](dev, now + timedelta(seconds=30)), "online")
        self.assertEqual(env["connection_state"](dev, now + timedelta(seconds=31)), "offline")
        self.assertEqual(env["connection_state"](dev, now - timedelta(seconds=1)), "offline")
        job = Obj(original_filename="live-capture:lab", status="running", data_source_id=1, id=uuid4())
        env["_assert_registered_sensor_session"] = MagicMock(return_value=dev)
        for expected in (value, None):
            db.get.side_effect = [job, src]
            result = asyncio.run(env["live_capture_heartbeat"](job.id, MagicMock(), db, None, None))
            self.assertEqual(result["delivery_policy"], expected)
            args = Obj(batch_size=10, flush_seconds=5)
            sensor.apply_delivery(args, result["delivery_policy"])
            self.assertEqual(args.batch_size, 7 if expected else 10)
            dev.sensor_id = uuid4()

    def test_usage(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(sensor.time, "monotonic", side_effect=[0, 2]), patch.object(sensor.time, "process_time", side_effect=[0, 1]):
            root = Path(folder)
            (root / "batch").write_bytes(b"123")
            meter = sensor.ResourceWindow()
            meter.record(200000, 20)
            meter.record(200000, 20, True)
            report = meter.report(root, 300 << 20)
            self.assertEqual(report["disk_bytes"], 3)
            self.assertEqual(report["exceeded"], ["cpu_percent", "peak_bytes", "bytes_per_second"])
            self.assertEqual((report["events"], report["batches"], report["retries"]), (40, 2, 1))

    def test_package(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            package = root / "sensor.zip"
            service = MagicMock()
            lab.build(package)
            lab.stage(root, package, service)
            app = root / "opt/sentinel-sensor"
            state = app / "spool/queued"
            state.write_bytes(b"queued")
            script = app / "live_sensor.py"
            script.write_bytes(b"old")
            lab.stage(root, package, service)
            self.assertEqual(script.read_bytes(), (sensor_dir / script.name).read_bytes())
            self.assertIn("/opt/sentinel-sensor/spool", (root / "etc/systemd/system" / lab.UNIT).read_text())
            self.assertNotIn(b"\r", (root / "etc/systemd/system" / lab.UNIT).read_bytes())
            lab.uninstall(root, service)
            self.assertFalse(script.exists())
            self.assertEqual(state.read_bytes(), b"queued")
            self.assertEqual(service.call_args_list, [call("daemon-reload"), call("enable", "--now", lab.UNIT),
                call("stop", lab.UNIT), call("daemon-reload"), call("enable", "--now", lab.UNIT),
                call("disable", "--now", lab.UNIT), call("daemon-reload")])


if __name__ == "__main__":
    unittest.main()
