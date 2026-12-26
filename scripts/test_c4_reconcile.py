"""Synthetic validator fixtures only. These checks do not measure capacity."""
import unittest

from scripts.c4_reconcile import reconcile

SHA = "a" * 40


def fixture():
    sent = [(str(i), str(i % 100), i // 20 if i < 36000 else 1800 + (i - 36000) // 100)
            for i in range(66000)]
    return dict(sha=SHA, simulation=False, path="ingest-api/search-api", errors=0,
                backlog=0, quarantined=0, lab_authorization="fixture", run_id="fixture",
                operator_ref="fixture", fixture_digest="b" * 64, sent=sent,
                stored=[(key, device) for key, device, _ in reversed(sent)],
                search=[("0", 24, 200, 9000)] * 5 + [
                    (str(i), 24, 200, 10 if i < 95 else 3000) for i in range(100)
                ])


class ExportTests(unittest.TestCase):
    def test_warmup_and_nearest_rank(self):
        result = reconcile(SHA, fixture())
        self.assertEqual(result, dict(sha=SHA, matched=66000, p95_ms=10, review_required=True))

    def test_wrong_source(self):
        data = fixture()
        for change in (dict(sha="b" * 40), dict(simulation=True), dict(path="sql"),
                       dict(errors=False), dict(backlog=1), dict(lab_authorization="")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                reconcile(SHA, data | change)

    def test_invalid_observations(self):
        for field, value in [
            ("stored", ("65998", "98")), ("stored", ("65999", "wrong")),
            ("sent", ("0", "0", 1800)), ("sent", ("1", "1", 0)),
            ("search", ("0", 24, 200, float("nan"))), ("search", ("0", 24, 200, 2000)),
            ("search", ("0", 24, 503, 10)), ("search", ("1", 24, 200, 10)),
        ]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                data = fixture()
                data[field][5 if field == "search" else 0] = value
                reconcile(SHA, data)
