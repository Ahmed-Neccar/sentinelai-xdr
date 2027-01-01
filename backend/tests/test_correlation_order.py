"""Synthetic candidate selection. No session, sensor or actions."""

import unittest
from datetime import UTC, datetime, timedelta
from itertools import permutations

from app.correlation.service import ranked_match, should_group

START = datetime(2026, 1, 1, tzinfo=UTC)


def finding(seconds=0, entity="host:test", source="192.0.2.1"):
    return {
        "rule_id": "auth_bruteforce",
        "created_at": START + timedelta(seconds=seconds),
        "entities": {entity} if entity else set(),
        "evidence": {"src_ip": source} if source else {},
    }


class CorrelationOrder(unittest.TestCase):
    def test_nearest_shared_entity_wins_independent_of_query_order(self):
        cases = [
            ("1", finding(-1, "host:other")),
            ("2", finding(-120)),
            ("3", finding(-60, source=None)),
            ("4", finding(-1801)),
        ]
        for order in permutations(cases):
            with self.subTest(order=[key for key, _ in order]):
                matches = [
                    hit for key, other in order
                    if (hit := ranked_match(finding(), other, key, "d"))
                ]
                rank, reason = min(matches)
                self.assertEqual(rank[-2], "3")
                self.assertIn("host", reason)
                self.assertNotIn("host:test", reason)

    def test_stable_tie_break_and_window_boundaries(self):
        edge = finding(-1800)
        edge["created_at"] = edge["created_at"].isoformat()
        hits = [ranked_match(finding(), edge, key, "d") for key in ("b", "a")]
        self.assertEqual(min(hits)[0][-2], "a")
        self.assertIsNone(ranked_match(finding(), finding(-1801), "x", "d"))
        self.assertIsNone(ranked_match(finding(), dict(edge, created_at="bad"), "x", "d"))

    def test_empty_source_and_malformed_metadata_do_not_connect_cases(self):
        for evidence in [
            {"src_ip": " "}, {"group_key": 1}, {"src_ip": ["not an address"]},
            {"group_key": "src_ip=  "}, ["noise"],
        ]:
            with self.subTest(evidence=evidence):
                other = dict(finding(entity=None), evidence=evidence)
                self.assertFalse(should_group(other, other)[0])

    def test_family_and_source_only_fallback(self):
        matching = finding(-5, entity=None)
        self.assertIn("source IP", ranked_match(finding(), matching, "x", "d")[1])
        self.assertIsNone(ranked_match(finding(), dict(matching, rule_id="unknown"), "x", "d"))
        self.assertIsNone(ranked_match(finding(), finding(entity=None, source=None), "x", "d"))
