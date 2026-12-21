import sys
import unittest
from pathlib import Path
from queue import SimpleQueue
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

with (
    patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]),
    patch.dict(sys.modules, {"scapy": MagicMock(), "scapy.all": MagicMock()}),
):
    sys.modules.pop("live_sensor", None)
    import live_sensor as sensor


class FlowQualityTests(unittest.TestCase):
    def test_first_event_and_repeat_boundary(self):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        for layer, protocol in ((sensor.TCP, "tcp"), (sensor.UDP, "udp")):
            with self.subTest(protocol=protocol), patch.object(sensor, "time") as clock:
                packet = {sensor.IP: ip, layer: SimpleNamespace(sport=12345, dport=53, flags=0x02)}
                seen = {}
                output = SimpleQueue()
                for now, emit in ((0.0, True), (14.999, False), (15.0, True)):
                    clock.monotonic.return_value = now
                    sensor.parse_packet(
                        packet, interface="fake", host="test", seen=seen, output=output,
                    )
                    if emit:
                        self.assertFalse(output.empty(), now)
                        self.assertEqual(output.get_nowait()["protocol"], protocol)
                    self.assertTrue(output.empty(), now)


if __name__ == "__main__":
    unittest.main()
