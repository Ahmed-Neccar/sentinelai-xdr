import sys
import unittest
from decimal import Decimal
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


class TcpFlagsQualityTests(unittest.TestCase):
    def test_invalid_flags_do_not_suppress_next_syn(self):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        flow = ("tcp", ip.src, ip.dst, 12345, 443)
        for fields in ({}, {"flags": None}, {"flags": "bad"}, {"flags": 2.5},
                       {"flags": Decimal("2.5")},
                       {"flags": b"2"}, {"flags": bytearray(b"2")},
                       {"flags": -510}, {"flags": 0x202}, {"flags": "+2"},
                       {"flags": " 2 "}, {"flags": "\u0662"}, {"flags": "0_2"}):
            with self.subTest(fields=fields):
                seen = {("udp", ip.src, ip.dst, 12345, 443): 1.0}
                original = seen.copy()
                output = SimpleQueue()
                tcp = SimpleNamespace(sport=12345, dport=443, **fields)
                packet = {sensor.IP: ip, sensor.TCP: tcp}
                options = dict(interface="fake", host="test", seen=seen, output=output)
                sensor.parse_packet(packet, **options)
                self.assertTrue(output.empty())
                self.assertEqual(seen, original)

                tcp.flags = 0x02
                sensor.parse_packet(packet, **options)
                self.assertEqual(set(seen), set(original) | {flow})
                self.assertEqual(output.get_nowait()["protocol"], "tcp")
                self.assertTrue(output.empty())

    def test_initial_syn_flags(self):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        for syn in (0x02, 0xC2, "2", "002", "194"):  # SYN, SYN with ECE and CWR
            with self.subTest(syn=syn):
                seen = {}
                output = SimpleQueue()
                bits = int(syn)
                for flags in (bits | 0x01, bits | 0x04, bits | 0x10, 0, syn):
                    tcp = SimpleNamespace(sport=12345, dport=443, flags=flags)
                    sensor.parse_packet(
                        {sensor.IP: ip, sensor.TCP: tcp},
                        interface="fake", host="test", seen=seen, output=output,
                    )
                    if flags != syn:
                        self.assertTrue(output.empty(), flags)
                        self.assertEqual(seen, {}, flags)
                self.assertEqual(set(seen), {("tcp", ip.src, ip.dst, 12345, 443)})
                self.assertEqual(output.get_nowait()["protocol"], "tcp")
                self.assertTrue(output.empty())
