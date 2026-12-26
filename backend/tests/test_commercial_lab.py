import unittest
from datetime import UTC, datetime, timedelta

from app.detection.commercial_lab import TenantRules, compare, correlate, error_rates


def event(i, domain="identity", kind="login", **kwargs):
    row = dict(
        id=str(i),
        tenant_id="a",
        username="u",
        domain=domain,
        severity="high",
        event_type=kind,
        event_time=datetime(2025, 1, 1, tzinfo=UTC) + timedelta(seconds=i),
    )
    return row | kwargs


SPEC = dict(
    rule_id="local",
    title="login",
    severity="high",
    threshold=1,
    window_seconds=60,
    group_by=["username"],
    match={"event_type": "login"},
)


class Lab(unittest.TestCase):
    def test_window(self):
        rows = [event(59), event(60, "endpoint"), event(69, "cloud")]
        self.assertFalse(correlate("a", rows, 9))
        for change in (dict(username="v"), dict(tenant_id="b"), dict(username="")):
            self.assertFalse(correlate("a", rows[:2] + [rows[2] | change], 10))
        more = [event(70), event(90), event(91, "cloud"), event(92, "endpoint")]
        alerts = correlate("a", reversed(rows + rows + more), 10)
        self.assertEqual([a["suppressed"] for a in alerts], [1, 0])
        self.assertEqual(len(alerts[0]["signals"]), 4)

    def test_rules(self):
        rules = TenantRules()
        rows = [event(1), event(2, tenant_id="b")]
        draft = dict(SPEC, threshold=2)
        for tenant in ("a", "b"):
            rules.publish(tenant, SPEC)
        self.assertEqual(rules.preview("a", draft, rows), [])
        self.assertEqual(rules.stats("a", "local", 1), {})
        self.assertEqual(rules.run("a", "local", rows)[0]["event_ids"], ["1"])
        stats = rules.stats("a", "local", 1)
        self.assertGreaterEqual(stats.pop("elapsed_ns"), 0)
        self.assertEqual(stats, dict(events=1, alerts=1, runs=1))
        rules.publish("a", draft)
        draft["threshold"] = 1
        self.assertFalse(rules.run("a", "local", rows))
        rules.mute("a", "local")
        self.assertEqual(rules.rollback("a", "local", 1), 3)
        self.assertFalse(rules.run("a", "local", rows))
        self.assertTrue(rules.run("b", "local", rows))
        rules.mute("a", "local", False)
        self.assertEqual(rules.run("a", "local", rows)[0]["rule_version"], 3)
        with self.assertRaises(ValueError):
            rules.rollback("a", "local", 0)

    def test_quality(self):
        train = [event(1, label=True), event(2, kind="read", label=False, severity="low")]
        test = [
            event(3, label=False, risk=2, severity="low"),
            event(4, kind="read", label=True, risk=5),
            event(5, label=True, risk=3),
            event(6, kind="read", label=False, risk=8, severity="low"),
        ]
        report = compare("a", train, test, SPEC, 5)
        self.assertEqual(report["rule"], dict(fp=["3"], fn=["4"], tp=1, tn=1))
        self.assertEqual(report["threshold"], dict(fp=["6"], fn=["5"], tp=1, tn=1))
        self.assertEqual(report["ml"], dict(fp=[], fn=["4"], tp=1, tn=2))
        rates = error_rates(report)
        for method in ("rule", "threshold", "ml"):
            self.assertEqual(rates[method]["false_negative_rate"], 0.5)
            self.assertEqual(rates[method]["false_positive_rate"], 0 if method == "ml" else 0.5)
        splits = ((test[:1], "false_negative_rate"), (test[1:2], "false_positive_rate"))
        for subset, missing in splits:
            for row in error_rates(compare("a", train, subset, SPEC, 5)).values():
                self.assertIsNone(row[missing])
        for bad in (train, [event(0, label=True)], [event(8, label=1)]):
            with self.assertRaises(ValueError):
                compare("a", train, bad, SPEC, 5)
