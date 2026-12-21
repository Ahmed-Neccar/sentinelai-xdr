import plistlib
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from sensor import macos_lab as mac
from sensor.device_evidence import missing_evidence

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
from types import ModuleType
from unittest.mock import patch

# Load pure adapters without importing the database job runner.
package = ModuleType("app.ingestion")
package.__path__ = [str(Path(sys.path[0]) / "app/ingestion")]
with patch.dict(sys.modules, {"app.ingestion": package}):
    from app.ingestion.parsers import COVERAGE_V1, RowError, normalize_generic, validate_normalized_event


class Commercial(unittest.TestCase):
    def test_mac(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = root / "agent.zip"
            calls = []
            def launch(action, target):
                calls.append(action)

            mac.build(package, "en0")
            ready = dict(bpf=True, tcpdump=True, runtime_ready=True)
            for key in ready:
                with self.assertRaises(PermissionError):
                    mac.stage(root, package, launch, **{**ready, key: False})
            self.assertFalse(calls)
            mac.stage(root, package, launch, **ready)
            app = root / mac.HOME[1:]
            state = app / "runtime/sensor-id"
            state.write_text("fixture")
            mac.build(package, "en1")
            mac.stage(root, package, launch, **ready)
            job = root / "Library/LaunchDaemons" / mac.PLIST
            config = plistlib.loads(job.read_bytes())
            self.assertIn("en1", config["ProgramArguments"])
            self.assertEqual(config["UserName"], "_sentinel")
            self.assertEqual(config["Umask"], 63)
            mac.uninstall(root, launch)
            mac.uninstall(root, launch)
            self.assertEqual(calls, ["bootstrap", "bootout", "bootstrap", "bootout"])
            self.assertFalse(job.exists())
            self.assertFalse((app / "live_sensor.py").exists())
            self.assertEqual(state.read_text(), "fixture")

    def test_reports(self):
        targets = {"Windows", "Linux", "macOS"}
        self.assertEqual(missing_evidence([]), targets)
        rows = [dict(platform=os, physical_device=True, simulated=False,
                     install_signature_verified=True, update_signature_verified=True, device_ref="fixture", signer="fixture",
                     before="1", after="2", install_verified=True, update_verified=True,
                     healthy_after_update=True, install_sha256="a"*64, update_sha256="b"*64)
                for os in targets]
        self.assertFalse(missing_evidence(rows))
        for change in (dict(simulated=True), dict(signer=" "), dict(install_signature_verified=False),
                       dict(update_signature_verified=None), dict(update_sha256="a"*64)):
            self.assertEqual(missing_evidence([dict(r, **change) for r in rows]), targets)
        rows[0]["update_verified"] = False
        self.assertEqual(missing_evidence(rows), {rows[0]["platform"]})

    def test_matrix(self):
        raw = dict(timestamp="2026-01-01T03:00:00+03:00", schema_version=1,
                   file_name="sample", identity_id="user1", src="192.0.2.1",
                   process_name="example", username="fixture", cloud_resource="instance")
        self.assertEqual(set(COVERAGE_V1.values()), set("process session file network identity cloud".split()))
        for kind, family in COVERAGE_V1.items():
            row = validate_normalized_event(normalize_generic(dict(raw, type=kind), 1), 1)
            self.assertEqual(row["event_time"].hour, 0)
            self.assertEqual(row["schema_version"], 1)
            self.assertEqual(row["attributes"]["event_family"], family)
            self.assertEqual(row["attributes"]["file_name"], "sample")
            self.assertEqual(row["attributes"]["identity_id"], "user1")
        raw.update(schema_version=2, type="file.create")
        with self.assertRaises(RowError):
            normalize_generic(raw, 1)
