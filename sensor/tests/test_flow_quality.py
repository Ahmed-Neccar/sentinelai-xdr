import sys
import unittest
from datetime import UTC, datetime, timedelta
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
    def test_tcp_syn_and_udp_connection_event_normalization(self):
        messages = {"tcp": "Observed initial TCP SYN", "udp": "Observed UDP flow"}
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        for protocol, layer, transport in (
            ("tcp", sensor.TCP, SimpleNamespace(sport=12345, dport=443, flags=0x02)),
            ("udp", sensor.UDP, SimpleNamespace(sport=12345, dport=53)),
        ):
            with self.subTest(protocol=protocol):
                output = SimpleQueue()
                sensor.parse_packet(
                    {sensor.IP: ip, layer: transport},
                    interface="fake", host="test", seen={}, output=output,
                )
                self.assertEqual(output.qsize(), 1)
                event = output.get_nowait()
                self.assertEqual(event["message"], messages[protocol])
                self.assertEqual(event["event_type"], "net.conn")
                self.assertEqual(event["severity"], "informational")

    @patch.object(sensor, "datetime")
    def test_tcp_syn_and_udp_event_time_is_utc(self, clock):
        expected = datetime(2025, 6, 12, 14, 23, 45, 123456, tzinfo=UTC)
        clock.now.side_effect = lambda tz=None: expected.astimezone(tz) if tz else expected.replace(tzinfo=None)
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        for protocol, layer, transport in (
            ("tcp", sensor.TCP, SimpleNamespace(sport=12345, dport=53, flags=0x02)),
            ("udp", sensor.UDP, SimpleNamespace(sport=12345, dport=53)),
        ):
            with self.subTest(protocol=protocol):
                output = SimpleQueue()
                sensor.parse_packet(
                    {sensor.IP: ip, layer: transport},
                    interface="fake", host="test", seen={}, output=output,
                )
                event = output.get_nowait()
                self.assertEqual(event["protocol"], protocol)
                timestamp = datetime.fromisoformat(event["event_time"])
                self.assertEqual(timestamp.utcoffset(), timedelta(0))
                self.assertEqual(timestamp, expected)

    @patch.object(sensor.time, "monotonic", return_value=30.0)
    def test_dedup_key_depends_on_host_and_interface(self, _monotonic):
        packet = {
            sensor.IP: SimpleNamespace(src="192.0.2.1", dst="192.0.2.2"),
            sensor.UDP: SimpleNamespace(sport=12345, dport=53),
        }

        def event_key(host, interface):
            output = SimpleQueue()
            sensor.parse_packet(packet, interface=interface, host=host, seen={}, output=output)
            event = output.get_nowait()
            self.assertEqual(event["src_ip"], "192.0.2.1")
            self.assertEqual(event["host_id"], host)
            return event["dedup_key"]

        key = event_key("host-a", "fake0")
        self.assertEqual(key, event_key("host-a", "fake0"))
        self.assertNotEqual(key, event_key("host-b", "fake0"))
        self.assertNotEqual(key, event_key("host-a", "fake1"))

    @patch.object(sensor, "time")
    def test_tcp_syn_and_udp_deduplicate_independently(self, clock):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        tcp = {sensor.IP: ip, sensor.TCP: SimpleNamespace(sport=12345, dport=53, flags=0x02)}
        udp = {sensor.IP: ip, sensor.UDP: SimpleNamespace(sport=12345, dport=53)}
        seen = {}
        output = SimpleQueue()

        def parse(packet, now):
            clock.monotonic.return_value = now
            sensor.parse_packet(packet, interface="fake", host="test", seen=seen, output=output)

        keys = []
        for packet, protocol in ((tcp, "tcp"), (udp, "udp")):
            parse(packet, 30.0)
            self.assertFalse(output.empty(), protocol)
            event = output.get_nowait()
            self.assertEqual(event["event_type"], "net.conn")
            self.assertEqual(event["protocol"], protocol)
            keys.append(event["dedup_key"])
            self.assertTrue(output.empty(), protocol)
        self.assertNotEqual(*keys)

        for packet in (tcp, udp):
            parse(packet, 44.0)
            self.assertTrue(output.empty())

    @patch.object(sensor, "time")
    def test_reverse_udp_flows_deduplicate_independently(self, clock):
        seen = {}
        output = SimpleQueue()
        client = ("192.0.2.1", 12345)
        server = ("192.0.2.2", 53)

        def parse(src, dst, now):
            clock.monotonic.return_value = now
            packet = {
                sensor.IP: SimpleNamespace(src=src[0], dst=dst[0]),
                sensor.UDP: SimpleNamespace(sport=src[1], dport=dst[1]),
            }
            sensor.parse_packet(packet, interface="fake", host="test", seen=seen, output=output)

        directions = ((client, server), (server, client))
        keys = []
        for src, dst in directions:
            parse(src, dst, 30.0)
            event = output.get_nowait()
            self.assertEqual(event["protocol"], "udp")
            self.assertEqual((event["src_ip"], event["src_port"]), src)
            self.assertEqual((event["dst_ip"], event["dst_port"]), dst)
            keys.append(event["dedup_key"])
            self.assertTrue(output.empty())
        self.assertNotEqual(*keys)

        for src, dst in directions:
            parse(src, dst, 44.0)
            self.assertTrue(output.empty(), (src, dst))

    @patch.object(sensor, "time")
    def test_tcp_syn_source_ports_deduplicate_independently(self, clock):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        seen = {}
        output = SimpleQueue()
        keys = set()

        def parse(port, now):
            clock.monotonic.return_value = now
            packet = {
                sensor.IP: ip,
                sensor.TCP: SimpleNamespace(sport=port, dport=443, flags=0x02),
            }
            sensor.parse_packet(packet, interface="fake", host="test", seen=seen, output=output)

        ports = (12345, 12346)
        for port in ports:
            parse(port, 30.0)
            self.assertEqual(output.qsize(), 1, port)
            event = output.get_nowait()
            self.assertEqual(event["event_type"], "net.conn")
            self.assertEqual(event["protocol"], "tcp")
            self.assertEqual((event["src_port"], event["dst_port"]), (port, 443))
            keys.add(event["dedup_key"])
        self.assertEqual(len(keys), 2)

        for port in ports:
            parse(port, 44.999)
            self.assertTrue(output.empty(), port)

    @patch.object(sensor, "time")
    def test_tcp_syn_destination_ports_deduplicate_independently(self, clock):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        packets = {
            port: {sensor.IP: ip, sensor.TCP: SimpleNamespace(sport=12345, dport=port, flags=0x02)}
            for port in (443, 8443)
        }
        seen = {}
        output = SimpleQueue()
        keys = set()

        clock.monotonic.return_value = 30.0
        for port, packet in packets.items():
            sensor.parse_packet(packet, interface="fake", host="test", seen=seen, output=output)
            self.assertFalse(output.empty(), port)
            event = output.get_nowait()
            self.assertEqual(event["event_type"], "net.conn")
            self.assertEqual(event["protocol"], "tcp")
            self.assertEqual((event["src_ip"], event["src_port"]), (ip.src, 12345))
            self.assertEqual((event["dst_ip"], event["dst_port"]), (ip.dst, port))
            keys.add(event["dedup_key"])
            self.assertTrue(output.empty(), port)

        self.assertEqual(len(keys), 2)
        expected = {("tcp", ip.src, ip.dst, 12345, port): 30.0 for port in packets}
        self.assertEqual(seen, expected)

        clock.monotonic.return_value = 44.0
        for port, packet in packets.items():
            sensor.parse_packet(packet, interface="fake", host="test", seen=seen, output=output)
            self.assertTrue(output.empty(), port)
        self.assertEqual(seen, expected)

    @patch.object(sensor, "time")
    def test_udp_flows_differing_by_one_port_deduplicate_independently(self, clock):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        ports = ((12345, 53), (12346, 53), (12345, 54))
        seen = {}
        output = SimpleQueue()
        keys = set()

        def parse(sport, dport):
            packet = {
                sensor.IP: ip,
                sensor.UDP: SimpleNamespace(sport=sport, dport=dport),
            }
            sensor.parse_packet(packet, interface="fake", host="test", seen=seen, output=output)

        clock.monotonic.return_value = 30.0
        for pair in ports:
            parse(*pair)
            self.assertFalse(output.empty(), pair)
            event = output.get_nowait()
            self.assertEqual(event["protocol"], "udp")
            self.assertEqual((event["src_port"], event["dst_port"]), pair)
            self.assertNotIn(event["dedup_key"], keys, pair)
            keys.add(event["dedup_key"])
            self.assertTrue(output.empty(), pair)

        clock.monotonic.return_value = 44.0
        for pair in ports:
            parse(*pair)
            self.assertTrue(output.empty(), pair)

    @patch.object(sensor, "time")
    def test_flows_differing_by_one_ip_deduplicate_independently(self, clock):
        for network, prefix in ((sensor.IP, "192.0.2."), (sensor.IPv6, "2001:db8::")):
            src, dst = prefix + "1", prefix + "2"
            pairs = ((src, dst), (prefix + "3", dst), (src, prefix + "4"))
            for protocol, layer, transport in (
                ("tcp", sensor.TCP, SimpleNamespace(sport=12345, dport=53, flags=0x02)),
                ("udp", sensor.UDP, SimpleNamespace(sport=12345, dport=53)),
            ):
                with self.subTest(prefix=prefix, protocol=protocol):
                    seen = {}
                    output = SimpleQueue()
                    keys = set()
                    for now in (30.0, 44.0):
                        clock.monotonic.return_value = now
                        for source, destination in pairs:
                            packet = {
                                network: SimpleNamespace(src=source, dst=destination),
                                layer: transport,
                            }
                            sensor.parse_packet(
                                packet, interface="fake", host="test", seen=seen, output=output,
                            )
                            if now == 30.0:
                                self.assertFalse(output.empty(), (source, destination))
                                event = output.get_nowait()
                                self.assertEqual(event["event_type"], "net.conn")
                                self.assertEqual(event["protocol"], protocol)
                                self.assertEqual((event["src_ip"], event["dst_ip"]), (source, destination))
                                self.assertNotIn(event["dedup_key"], keys)
                                keys.add(event["dedup_key"])
                            self.assertTrue(output.empty(), (now, source, destination))

    @patch.object(sensor, "time")
    def test_udp_dedup_key_changes_at_300_second_boundary(self, clock):
        packet = {
            sensor.IP: SimpleNamespace(src="192.0.2.1", dst="192.0.2.2"),
            sensor.UDP: SimpleNamespace(sport=12345, dport=53),
        }
        seen = {}
        output = SimpleQueue()

        def key_at(now, seen):
            clock.monotonic.return_value = now
            sensor.parse_packet(packet, interface="fake", host="test", seen=seen, output=output)
            self.assertFalse(output.empty(), now)
            event = output.get_nowait()
            self.assertEqual(event["protocol"], "udp")
            self.assertTrue(output.empty(), now)
            return event["dedup_key"]

        first_key = key_at(30.0, seen)
        self.assertEqual(first_key, key_at(284.0, seen))
        # Isolate the last millisecond so it cannot suppress the event at 300.
        before_boundary = key_at(299.999, {})
        self.assertEqual(first_key, before_boundary)
        self.assertNotEqual(before_boundary, key_at(300.0, seen))

    @patch.object(sensor, "time")
    def test_repeat_suppression_survives_dedup_key_rollover(self, clock):
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        for protocol, layer, transport in (
            ("tcp", sensor.TCP, SimpleNamespace(sport=12345, dport=53, flags=0x02)),
            ("udp", sensor.UDP, SimpleNamespace(sport=12345, dport=53)),
        ):
            with self.subTest(protocol=protocol):
                packet = {sensor.IP: ip, layer: transport}
                flow = (protocol, ip.src, ip.dst, transport.sport, transport.dport)
                seen = {}
                output = SimpleQueue()
                keys = []
                for now in (299.0, 300.0, 314.0):
                    clock.monotonic.return_value = now
                    sensor.parse_packet(
                        packet, interface="fake", host="test", seen=seen, output=output,
                    )
                    if now == 300.0:
                        self.assertEqual(seen, {flow: 299.0})
                    else:
                        self.assertEqual(seen, {flow: now})
                        event = output.get_nowait()
                        self.assertEqual(event["protocol"], protocol)
                        keys.append(event["dedup_key"])
                    self.assertTrue(output.empty(), now)
                self.assertNotEqual(*keys)

    @patch.object(sensor, "time")
    def test_seen_prunes_expired_flows_only_above_20000(self, clock):
        clock.monotonic.return_value = 30.0
        ip = SimpleNamespace(src="192.0.2.1", dst="192.0.2.2")
        output = SimpleQueue()

        def flow(port):
            return ("udp", ip.src, ip.dst, port, 53)

        recent = {flow(port): 15.001 for port in range(1, 19_998)}
        seen = {**recent, flow(19_998): 15.0, flow(19_999): 14.0}

        def parse(port):
            packet = {sensor.IP: ip, sensor.UDP: SimpleNamespace(sport=port, dport=53)}
            sensor.parse_packet(packet, interface="fake", host="test", seen=seen, output=output)

        parse(20_000)
        self.assertEqual(len(seen), 20_000)
        self.assertEqual(output.get_nowait()["src_port"], 20_000)
        self.assertTrue(output.empty())

        parse(20_001)
        self.assertNotIn(flow(19_998), seen)
        self.assertNotIn(flow(19_999), seen)
        self.assertEqual(len(seen), 19_999)
        self.assertTrue(recent.items() <= seen.items())
        self.assertEqual(seen[flow(20_000)], 30.0)
        self.assertEqual(seen[flow(20_001)], 30.0)
        self.assertEqual(output.get_nowait()["src_port"], 20_001)
        parse(20_001)
        self.assertTrue(output.empty())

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
