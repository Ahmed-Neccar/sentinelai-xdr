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


class TcpFlagsQualityTests(unittest.TestCase):
    def test_initial_syn_flags(self):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        for syn in (0x02, 0xC2):  # SYN, SYN with ECE and CWR
            with self.subTest(syn=syn):
                seen = {}
                output = SimpleQueue()
                for flags in (syn | 0x01, syn | 0x04, syn | 0x10, 0, syn):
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
