import json
import sqlite3
import unittest
from unittest.mock import Mock

from app.connectors.offline_integrations import PassiveBatch, enrich_ip, simulate_notification


class Offline(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)

    def test_replay(self):
        batch = PassiveBatch(self.db)
        for source, row, key, kind in [
            ("zeek_json", {"ts": 1700000000, "id.orig_h": "192.0.2.1"}, "id.orig_p", "zeek.conn"),
            (
                "suricata_eve",
                {
                    "timestamp": "2026-01-01T00:00:00Z",
                    "src_ip": "192.0.2.1",
                    "event_type": "alert",
                    "alert": {"severity": 1},
                },
                "src_port",
                "suricata.alert",
            ),
        ]:
            good = json.dumps(row)
            events = list(batch.ingest(source, ["{", good, json.dumps(dict(row, **{key: 65536}))]))
            self.assertEqual([e.event_type for e in events], [kind])
            self.assertEqual(events[0].src_ip, "192.0.2.1")
            rejects = self.db.execute("SELECT id,line FROM passive_rejects ORDER BY id").fetchall()
            self.assertEqual([r[1] for r in rejects], [1, 3])
            for ticket, _ in rejects:
                with self.assertRaises(ValueError):
                    batch.replay(ticket, "[")
                self.assertEqual(batch.replay(ticket, good), events[0])
                with self.assertRaises(KeyError):
                    batch.replay(ticket, good)

    def test_privacy(self):
        ip = "192.0.2.1"
        lookup = Mock()
        self.assertEqual(list(enrich_ip(ip, {}, lookup=lookup).values()), [None] * 3)
        lookup.assert_not_called()
        fixtures = {
            "misp": {ip: {"response": {"Attribute": [{"value": ip}]}}},
            "virustotal": {ip: {"data": {"attributes": {"last_analysis_stats": {"malicious": 2}}}}},
            "abuseipdb": {ip: {"data": {"abuseConfidenceScore": 30}}},
        }
        expected = {
            "misp": {"matches": 1},
            "virustotal": {"malicious": 2},
            "abuseipdb": {"confidence": 30},
        }
        self.assertEqual(enrich_ip(ip, fixtures), expected)
        lookup.side_effect = lambda provider, key: fixtures[provider][key]
        self.assertEqual(enrich_ip(ip, {}, share=True, lookup=lookup), expected)
        self.assertEqual(lookup.call_count, 3)

    def test_delivery(self):
        for channel in ("teams", "slack", "telegram", "email"):
            sink = Mock(
                side_effect=[250 if channel == "email" else 200, 503, TimeoutError("private")]
            )
            for status in ("delivered", "failed", "failed"):
                self.assertEqual(simulate_notification(self.db, channel, sink), status)
            self.assertIn("SentinelAI XDR test", str(sink.call_args.args[1]))
            self.assertEqual(
                self.db.execute(
                    "SELECT status,error FROM simulated_delivery WHERE channel=? ORDER BY rowid",
                    (channel,),
                ).fetchall(),
                [("delivered", None), ("failed", "status_503"), ("failed", "transport_error")],
            )


if __name__ == "__main__":
    unittest.main()
