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

    def test_decimal_and_integer_ports_share_one_flow(self):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        for layer, protocol in ((sensor.TCP, "tcp"), (sensor.UDP, "udp")):
            with self.subTest(protocol=protocol), patch.object(sensor, "time") as clock:
                output = SimpleQueue()
                seen = {}
                for now, port in ((100, "0053"), (114, 53)):
                    clock.monotonic.return_value = now
                    header = SimpleNamespace(sport=port, dport=port, flags=2)
                    sensor.parse_packet(
                        {sensor.IP: ip, layer: header},
                        interface="fake", host="test", seen=seen, output=output,
                    )
                    self.assertEqual(len(seen), 1)
                    self.assertEqual(output.qsize(), 1)

                event = output.get_nowait()
                self.assertEqual(event["protocol"], protocol)
                for field in ("src_port", "dst_port"):
                    self.assertIs(type(event[field]), int)
                    self.assertEqual(event[field], 53)

    def test_oversized_ascii_ports_do_not_interrupt_capture(self):
        oversized = "9" * 5000
        self.assertIsNone(sensor._parse_port(oversized))
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        for layer, protocol in ((sensor.TCP, "tcp"), (sensor.UDP, "udp")):
            for field in ("sport", "dport"):
                with self.subTest(protocol=protocol, field=field):
                    output = SimpleQueue()
                    seen = {}
                    valid = {"sport": 12345, "dport": 53}

                    def submit(ports):
                        header = SimpleNamespace(flags=2, **ports)
                        sensor.parse_packet(
                            {sensor.IP: ip, layer: header},
                            interface="fake", host="test", seen=seen, output=output,
                        )

                    submit({**valid, field: oversized})
                    self.assertTrue(output.empty())
                    self.assertEqual(seen, {})
                    submit(valid)
                    self.assertEqual(len(seen), 1)
                    self.assertEqual(output.qsize(), 1)
                    event = output.get_nowait()
                    self.assertEqual(event["protocol"], protocol)
                    self.assertEqual((event["src_port"], event["dst_port"]), (12345, 53))

    def test_missing_ports_do_not_interrupt_capture(self):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        for layer, protocol in ((sensor.TCP, "tcp"), (sensor.UDP, "udp")):
            for ports in ({"sport": 12345}, {"dport": 53}, {}):
                with self.subTest(protocol=protocol, ports=ports):
                    output = SimpleQueue()
                    seen = {}

                    def submit(**fields):
                        sensor.parse_packet(
                            {sensor.IP: ip, layer: SimpleNamespace(flags=2, **fields)},
                            interface="fake", host="test", seen=seen, output=output,
                        )

                    submit(**ports)
                    self.assertTrue(output.empty())
                    self.assertEqual(seen, {})
                    submit(sport=12345, dport=53)
                    event = output.get_nowait()
                    self.assertEqual(event["protocol"], protocol)
                    self.assertEqual((event["src_port"], event["dst_port"]), (12345, 53))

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
