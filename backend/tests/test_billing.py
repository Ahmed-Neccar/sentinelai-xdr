import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from app.core.billing import PERIOD, SandboxBilling, simulate


class Billing(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "billing.db"
        self.key = b"synthetic" * 4
        self.now = 100000
        self.service = SandboxBilling(self.path, self.key, lambda: self.now)
        self.bill = self.service.issue("A", "starter")

    def message(self, **kwargs):
        return simulate(self.key, self.bill, timestamp=self.now, **kwargs)

    def test_cycle(self):
        s = self.service
        self.assertEqual(self.bill, s.issue("A", "starter"))
        self.assertEqual(self.bill["amount"], 2500)
        self.assertEqual(s.receive(*self.message(outcome="failed")), "failed")
        self.assertFalse(s.active("A"))
        self.assertEqual(s.receive(*self.message()), "paid")
        self.assertTrue(s.active("A"))
        self.assertRaises(ValueError, s.issue, "A", "starter")
        self.now += PERIOD
        self.assertFalse(s.active("A"))
        renewal = s.issue("A", "starter")
        self.assertNotEqual(self.bill, renewal)
        self.assertEqual(s.receive(*self.message()), "ignored")
        self.bill = renewal
        self.assertEqual(s.receive(*self.message()), "paid")
        self.assertTrue(s.active("A"))
        s.cancel("A")
        self.assertFalse(s.active("A"))

    def test_cancel_pending(self):
        self.service.cancel("A")
        self.assertEqual(self.service.receive(*self.message()), "ignored")
        self.assertFalse(self.service.active("A"))

    def test_concurrent_and_persistent(self):
        msg = self.message(event_id="same")
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(lambda _: self.service.receive(*msg), range(8)))
        self.assertCountEqual(results, ["paid"] + ["duplicate"] * 7)
        reopened = SandboxBilling(self.path, self.key, lambda: self.now)
        self.assertEqual(reopened.receive(*msg), "duplicate")
        self.assertRaises(
            ValueError, reopened.receive, *self.message(event_id="same", outcome="failed")
        )
        self.now += 100
        self.assertEqual(reopened.receive(*self.message()), "ignored")
        self.assertEqual(reopened.receive(*self.message(outcome="failed")), "ignored")
        self.assertTrue(reopened.active("A"))
        self.now += PERIOD - 100
        self.assertFalse(reopened.active("A"))

    def test_reject(self):
        receive = self.service.receive
        stamp, body, mac = self.message()
        self.assertRaises(PermissionError, receive, stamp, body + b" ", mac)
        for offset in (-301, 301):
            self.assertRaises(
                PermissionError, receive, *simulate(self.key, self.bill, timestamp=stamp + offset)
            )
        for change in (dict(tenant="B"), dict(amount=1), dict(currency="EUR"), dict(invoice="bad")):
            self.assertRaises(
                ValueError, receive, *simulate(self.key, self.bill | change, timestamp=stamp)
            )
        self.assertFalse(self.service.active("A"))
        self.assertEqual(receive(stamp, body, mac), "paid")
