"""Offline rollback checks for staged service updates."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from sensor import macos_lab as mac
from sensor.linux import package_lab as linux


class Rollback(unittest.TestCase):
    def test_failed_health_restores_previous_install_and_preserves_queue(self):
        for module in (linux, mac):
            with self.subTest(module=module.__name__), TemporaryDirectory() as folder:
                root = Path(folder)
                archive = root / "update.zip"
                service = Mock()
                options = {}
                if module is mac:
                    mac.build(archive, "en0")
                    options = dict(bpf=True, tcpdump=True, runtime_ready=True)
                    app = root / mac.HOME[1:]
                    definition = root / "Library/LaunchDaemons" / mac.PLIST
                else:
                    linux.build(archive)
                    app = root / "opt/sentinel-sensor"
                    definition = root / "etc/systemd/system" / linux.UNIT
                script = app / "live_sensor.py"

                def unhealthy():
                    self.assertTrue(script.exists())
                    self.assertNotEqual(script.read_bytes(), b"old")
                    return False

                def fail_activation():
                    with self.assertRaisesRegex(RuntimeError, "health probe"):
                        module.stage(root, archive, service, probe=unhealthy, **options)

                fail_activation()
                self.assertFalse(script.exists())
                self.assertFalse(definition.exists())
                module.stage(root, archive, service, probe=lambda: True, **options)
                script.write_bytes(b"old")
                definition.write_bytes(b"previous")
                queued = app / "spool/queued"
                queued.write_bytes(b"pending")
                service.reset_mock()
                fail_activation()
                self.assertEqual(script.read_bytes(), b"old")
                self.assertEqual(definition.read_bytes(), b"previous")
                self.assertEqual(queued.read_bytes(), b"pending")
                commands = [call.args[0] for call in service.call_args_list]
                cycle = ["bootout", "bootstrap"] if module is mac else [
                    "stop", "daemon-reload", "enable"
                ]
                self.assertEqual(commands, cycle * 2)
