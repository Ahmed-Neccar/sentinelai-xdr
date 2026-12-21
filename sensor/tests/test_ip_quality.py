import queue
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch


with patch.dict(sys.modules, {"scapy.all": MagicMock()}), patch.object(
    sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]
):
    sys.modules.pop("live_sensor", None)
    import live_sensor as sensor


class IPQualityTests(unittest.TestCase):
    def packets(self):
        for layer, src, dst, wrong in (
            (sensor.IP, "192.0.2.1", "198.51.100.2", "::1"),
            (sensor.IPv6, "2001:DB8::1", "2001:db8::2", "192.0.2.1"),
        ):
            for transport, protocol in ((sensor.TCP, "tcp"), (sensor.UDP, "udp")):
                yield layer, src, dst, wrong, transport, protocol

    def parse(self, layer, addresses, transport, seen, payload=None):
        output = queue.SimpleQueue()
        packet = {
            layer: SimpleNamespace(**addresses),
            transport: SimpleNamespace(flags=2, sport=12345, dport=443),
        }
        if payload is not None:
            packet[transport].payload = payload
            packet[layer].payload = packet[transport]
            packet["Raw"] = SimpleNamespace(load=payload)
        sensor.parse_packet(packet, interface="test", host="fixture", seen=seen, output=output)
        return output

    def test_payload_excluded_from_connection_events(self):
        for layer, src, dst, _, transport, protocol in self.packets():
            with self.subTest(src=src, protocol=protocol):
                marker = f"PRIVATE_PAYLOAD_{protocol}_{src}"
                output = self.parse(layer, dict(src=src, dst=dst), transport, {},
                                    payload=marker.encode("ascii"))
                event = output.get_nowait()
                self.assertTrue(output.empty())
                self.assertEqual(event["event_type"], "net.conn")
                self.assertEqual(event["capture_method"], "passive_headers_only")
                self.assertNotIn(marker, repr(event))

    def test_missing_layers_leave_state_ready_for_valid_packet(self):
        for layer, src, dst, _, transport, protocol in self.packets():
            with self.subTest(src=src, protocol=protocol):
                network = {layer: SimpleNamespace(src=src, dst=dst)}
                segment = {transport: SimpleNamespace(flags=2, sport=12345, dport=443)}
                seen = {"existing": 1}
                output = queue.SimpleQueue()
                for packet in (segment, network):
                    sensor.parse_packet(packet, interface="test", host="fixture",
                                        seen=seen, output=output)
                    self.assertTrue(output.empty())
                    self.assertEqual(seen, {"existing": 1})

                sensor.parse_packet({**network, **segment}, interface="test", host="fixture",
                                    seen=seen, output=output)
                event = output.get_nowait()
                self.assertEqual(event["event_type"], "net.conn")
                self.assertEqual(event["protocol"], protocol)
                self.assertTrue(output.empty())
                self.assertIn((protocol, src.lower(), dst, 12345, 443), seen)

    def test_invalid_endpoints(self):
        for layer, src, dst, wrong, transport, protocol in self.packets():
            for field in ("src", "dst"):
                for value in ("", " ", "999.0.0.1", "2001:::1", wrong, None, 1, [], ...):
                    with self.subTest(src=src, protocol=protocol, field=field, value=value):
                        addresses = dict(src=src, dst=dst)
                        if value is ...:
                            del addresses[field]
                        else:
                            addresses[field] = value
                        seen = {"existing": 1}
                        self.assertTrue(self.parse(layer, addresses, transport, seen).empty())
                        self.assertEqual(seen, {"existing": 1})

    def test_ipv6_spellings_share_flow_for_15_seconds(self):
        forms = (
            dict(src="2001:DB8::1", dst="2001:DB8::2"),
            dict(src="2001:0db8:0000:0000:0000:0000:0000:0001",
                 dst="2001:0db8:0000:0000:0000:0000:0000:0002"),
            dict(src="2001:db8::1", dst="2001:db8::2"),
        )
        for transport, protocol in ((sensor.TCP, "tcp"), (sensor.UDP, "udp")):
            with self.subTest(protocol=protocol), patch.object(sensor, "time") as clock:
                clock.monotonic.side_effect = [100, 107, 114.999, 115]
                seen = {}
                flow = (protocol, "2001:db8::1", "2001:db8::2", 12345, 443)
                first = self.parse(sensor.IPv6, forms[0], transport, seen)
                event = first.get_nowait()
                self.assertTrue(first.empty())
                self.assertEqual((event["src_ip"], event["dst_ip"]), flow[1:3])
                for addresses in forms[1:]:
                    self.assertTrue(self.parse(sensor.IPv6, addresses, transport, seen).empty())
                self.assertEqual(seen, {flow: 100})
                renewed = self.parse(sensor.IPv6, forms[2], transport, seen)
                self.assertEqual(renewed.get_nowait()["dedup_key"], event["dedup_key"])
                self.assertTrue(renewed.empty())
                self.assertEqual(seen, {flow: 115})

    def test_valid_fields(self):
        for layer, src, dst, _, transport, protocol in self.packets():
            with self.subTest(src=src, protocol=protocol):
                seen = {}
                output = self.parse(layer, dict(src=src, dst=dst), transport, seen)
                event = output.get_nowait()
                self.assertTrue(output.empty())
                flow = (protocol, src.lower(), dst, 12345, 443)
                self.assertEqual(list(seen), [flow])
                self.assertEqual(tuple(event[k] for k in (
                    "protocol", "src_ip", "dst_ip", "src_port", "dst_port"
                )), flow)
                self.assertEqual(event["host_id"], "fixture")
                self.assertEqual(event["capture_interface"], "test")
                self.assertEqual(event["event_type"], "net.conn")
                self.assertTrue(event["event_time"])
                self.assertEqual(len(event["dedup_key"]), 64)


if __name__ == "__main__":
    unittest.main()
