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


class PortQualityTests(unittest.TestCase):
    def test_ascii_decimal_strings(self):
        for value, expected in (("0", 0), ("0053", 53), ("65535", 65535)):
            with self.subTest(value=value):
                self.assertEqual(sensor._parse_port(value), expected)

    def test_invalid_ports_do_not_interrupt_capture(self):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        for layer, protocol in ((sensor.TCP, "tcp"), (sensor.UDP, "udp")):
            with self.subTest(protocol=protocol):
                output = SimpleQueue()
                seen = {}

                def submit(src, dst):
                    header = SimpleNamespace(sport=src, dport=dst, flags=2)
                    sensor.parse_packet(
                        {sensor.IP: ip, layer: header},
                        interface="fake", host="test", seen=seen, output=output,
                    )

                for invalid in (
                    -1, 65536, "bad", None, 1.5, True, "", "1_2", " 1", "1 ",
                    "1\n", "+1", "-0", "\uff11", "65536",
                ):
                    submit(invalid, 53)
                    submit(53, invalid)
                self.assertTrue(output.empty())
                self.assertFalse(seen)
                for src, dst in ((0, 65535), (65535, 0)):
                    submit(src, dst)
                    event = output.get_nowait()
                    self.assertEqual(event["protocol"], protocol)
                    self.assertEqual((event["src_port"], event["dst_port"]), (src, dst))


if __name__ == "__main__":
    unittest.main()
