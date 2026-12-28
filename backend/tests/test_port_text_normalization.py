"""Port text grammar and detection controls (offline, no live traffic)."""

import unittest

from app.detection.builtin_rules import BUILTIN_RULES
from app.detection.port_scan import evaluate_unique_port_rule
from app.ingestion.parsers import ADAPTERS, validate_normalized_event

STAMP = "2026-01-15T12:00:00Z"
SRC = "192.0.2.10"
ADAPTERS_TO_TEST = ("generic_json", "generic_csv", "zeek_nested", "zeek_dotted", "suricata_eve")
VALID_FORMS = (
    (0, 0), (12, 12), (65535, 65535),
    ("0", 0), ("65535", 65535), ("00012", 12),
    ("+12", 12), (" 12 ", 12), ("\t12\r\n", 12), ("\u00a012\u00a0", 12), ("-0", 0),
)
BAD_TEXT = (
    "1_2", "１２", "١٢", "1２", "1,2", "1.2", "1 2", "1\t2", "1e2", "1E+2",
    "0xC", "12.0", "−12", "-1", "65536", "", " ", "NaN", "inf", "12/3",
)
BAD_VALUES = (None, True, False, 12.0, 12.9, -1, 65536, float("inf"), float("nan"), [], {})
PORT_RULE = next(rule for rule in BUILTIN_RULES if rule["rule_id"] == "port_scan_like")


def fixture(adapter, value, marker, src=SRC):
    if adapter.startswith("generic"):
        return {
            "event_time": STAMP, "event_type": "net.conn", "src_ip": src,
            "src_port": value, "dst_port": value, "dedup_key": marker,
            "synthetic_id": marker,
        }
    if adapter.startswith("zeek"):
        record = {"ts": STAMP, "uid": marker, "synthetic_id": marker}
        data = {"orig_h": src, "orig_p": value, "resp_p": value}
        if adapter == "zeek_nested":
            record["id"] = data
        else:
            record.update({f"id.{key}": val for key, val in data.items()})
        return record
    return {
        "timestamp": STAMP, "event_type": "flow", "src_ip": src,
        "src_port": value, "dest_port": value, "synthetic_id": marker,
    }


def adapter_name(adapter):
    return "zeek_json" if adapter.startswith("zeek") else adapter


def normalized(adapter, value, marker, src=SRC):
    event = validate_normalized_event(
        ADAPTERS[adapter_name(adapter)](fixture(adapter, value, marker, src), 1), 1
    )
    return {**event, "id": marker}


class PortTextNormalization(unittest.TestCase):
    def test_port_types_bounds_and_text(self):
        for adapter in ADAPTERS_TO_TEST:
            # CSV text is tested as text; actual numeric JSON types are tested on JSON adapters.
            forms = VALID_FORMS + tuple((item, None) for item in BAD_TEXT)
            if adapter != "generic_csv":
                forms += tuple((item, None) for item in BAD_VALUES)
            else:
                forms = tuple((item, expected) for item, expected in forms if isinstance(item, str))
            for value, expected in forms:
                with self.subTest(adapter=adapter, value=value):
                    result = normalized(adapter, value, "matrix")
                    for field in ("src_port", "dst_port"):
                        self.assertIs(type(result[field]), type(expected))
                        self.assertEqual(result[field], expected)

    def test_malformed_text_cannot_create_twelfth_distinct_port(self):
        for adapter in ADAPTERS_TO_TEST:
            valid = [
                normalized(adapter, str(port), f"valid-{port}")
                for port in range(1000, 1011)
            ]
            for bad in ("1_2", "１２", "١٢", "1２", "1e2", "1 2", "1,2"):
                with self.subTest(adapter=adapter, invalid=bad):
                    event = normalized(adapter, bad, "invalid")
                    found = evaluate_unique_port_rule(PORT_RULE, [*valid, event])
                    self.assertEqual(found, [])
            positive = normalized(adapter, " 65535 ", "positive")
            findings = evaluate_unique_port_rule(PORT_RULE, [*valid, positive])
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["evidence"]["unique_dst_ports"], 12)
            self.assertEqual(set(findings[0]["event_ids"]), {event["id"] for event in valid}
                             | {"positive"})
