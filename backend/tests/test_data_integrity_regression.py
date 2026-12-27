"""Synthetic regression cases for event normalization and count rules (#186)."""

import json
import unittest
from datetime import UTC, datetime

from app.detection.distinct import evaluate_distinct_rule
from app.detection.engine import evaluate_rule
from app.ingestion.parsers import ADAPTERS, RowError, load_records, validate_normalized_event


class DataIntegrityRegression(unittest.TestCase):
    def test_zeek_epoch_and_iso_have_same_utc_timestamp(self):
        expected = datetime(2026, 10, 23, 10, 0, 0, 125000, tzinfo=UTC)
        for timestamp in (expected.timestamp(), "2026-10-23T13:00:00.125+03:00"):
            with self.subTest(timestamp=timestamp):
                event = validate_normalized_event(
                    ADAPTERS["zeek_json"]({"ts": timestamp, "uid": "C-test"}, 1), 1
                )
                self.assertEqual(event["event_time"], expected)

    def test_zeek_invalid_epoch_is_row_error(self):
        for timestamp in (True, float("inf"), float("nan"), 10**30):
            with self.subTest(timestamp=timestamp):
                with self.assertRaises(RowError) as error:
                    ADAPTERS["zeek_json"]({"ts": timestamp}, 7)
                self.assertEqual(error.exception.row_number, 7)

    def test_zeek_byte_counts_are_numeric(self):
        for fields, expected in (({"orig_bytes": 12, "resp_bytes": 30}, 42),
                                 ({"orig_bytes": "12", "resp_bytes": "30"}, 42),
                                 ({"orig_bytes": None, "resp_bytes": 30}, 30)):
            with self.subTest(fields=fields):
                event = ADAPTERS["zeek_json"]({"ts": "2026-10-23T10:00:00Z", **fields}, 1)
                self.assertEqual(event["attributes"]["bytes"], expected)
                self.assertIs(type(event["attributes"]["bytes"]), int)

    def test_invalid_zeek_bytes_are_quarantinable(self):
        for value in (-1, True, 1.5, {"bogus": 2}, "bogus"):
            with self.subTest(value=value):
                with self.assertRaises(RowError) as error:
                    ADAPTERS["zeek_json"]({
                        "ts": "2026-10-23T10:00:00Z", "orig_bytes": value,
                    }, 8)
                self.assertEqual(error.exception.row_number, 8)
                self.assertNotIn("bogus", error.exception.message)

    def test_json_lines_stable_order_and_limit(self):
        events = [{"event_type": "net.conn", "dedup_key": "a"},
                  {"event_type": "net.conn", "dedup_key": "b"}]
        data = ("\n".join(json.dumps(event) for event in events) + "\n").encode()
        self.assertEqual(load_records(data, "events.jsonl", "generic_json", 2), events)
        with self.assertRaisesRegex(ValueError, "Row count exceeds limit of 1"):
            load_records(data, "events.jsonl", "generic_json", 1)
        with self.assertRaises(ValueError):
            load_records(data + b'{"broken":', "events.jsonl", "generic_json", 3)
        wrapped = json.dumps({"events": events}, indent=2).encode()
        self.assertEqual(load_records(wrapped, "events.json", "generic_json", 2), events)

    def test_malformed_port_does_not_become_real_port(self):
        for value, expected in ((True, None), (443.9, None), (float("inf"), None),
                                ("443", 443), (443, 443), (0, 0), (65535, 65535)):
            with self.subTest(value=value):
                raw = {"event_time": "2026-10-23T10:00:00Z", "event_type": "net.conn",
                       "dst_port": value}
                self.assertEqual(ADAPTERS["generic_json"](raw, 1)["dst_port"], expected)

    def test_bad_group_values_do_not_crash_or_hide_valid_finding(self):
        spec = {"rule_id": "synthetic", "title": "Synthetic", "severity": "low",
                "group_by": ["username"], "threshold": 2,
                "window_seconds": 300, "match": {"event_type": "auth.failure"}}
        def event(identifier, username):
            raw = {"event_time": "2026-10-23T10:00:00Z", "event_type": "auth.failure",
                   "username": username}
            return {**validate_normalized_event(ADAPTERS["generic_json"](raw, 1), 1),
                    "id": identifier, "username": username}
        bad = [event("bad-array", ["alice"]), event("bad-dict", {"name": "alice"})]
        first, second = event("one", "alice"), event("two", "alice")
        self.assertEqual(evaluate_rule(spec, [first, *bad]), [])
        findings = evaluate_rule(spec, [second, *bad, first])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["evidence"]["count"], 2)
        self.assertEqual(set(findings[0]["event_ids"]), {"one", "two"})

    def test_container_text_cannot_trigger_process_rule(self):
        spec = {"rule_id": "synthetic", "title": "Synthetic", "severity": "low",
                "group_by": ["host_id"], "threshold": 1, "match": {
                    "event_type": "process.start",
                    "attributes.process_name": {"op": "contains", "value": "example.exe"}}}
        def event(value):
            raw = {"event_time": "2026-10-23T10:00:00Z", "event_type": "process.start",
                   "host_id": "synthetic-host", "process_name": value}
            return {**validate_normalized_event(ADAPTERS["generic_json"](raw, 1), 1), "id": "e"}
        self.assertEqual(evaluate_rule(spec, [event(["example.exe"])]), [])
        self.assertEqual(evaluate_rule(spec, [event({"name": "example.exe"})]), [])
        self.assertEqual(len(evaluate_rule(spec, [event("EXAMPLE.EXE")])), 1)

    def test_unrepresentable_utc_timestamp_becomes_row_error(self):
        for ts in ("0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"):
            with self.subTest(ts=ts):
                with self.assertRaises(RowError) as error:
                    ADAPTERS["generic_json"]({"event_time": ts, "event_type": "net.conn"}, 4)
                self.assertEqual(error.exception.row_number, 4)

    def test_non_scalar_usernames_do_not_inflate_distinct_count(self):
        spec = {"rule_id": "synthetic", "title": "Synthetic", "severity": "low",
                "distinct_field": "username", "group_by": ["src_ip"], "threshold": 2,
                "window_seconds": 300, "match": {"event_type": "auth.failure"}}

        def event(identifier, username):
            return {"id": identifier, "event_time": datetime(2026, 10, 23, tzinfo=UTC),
                    "event_type": "auth.failure", "src_ip": "192.0.2.1",
                    "attributes": {"username": username}}

        first = event("one", "alice")
        bad = [event("bad-array", ["bob"]), event("bad-dict", {"name": "carol"})]
        self.assertEqual(evaluate_distinct_rule(spec, [first, *bad]), [])
        findings = evaluate_distinct_rule(spec, [first, *bad, event("two", "bob")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["evidence"]["count"], 2)
        self.assertEqual(set(findings[0]["event_ids"]), {"one", "two"})
