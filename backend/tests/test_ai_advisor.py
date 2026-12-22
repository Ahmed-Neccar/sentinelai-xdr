import unittest
from datetime import UTC, datetime

from app.core.advisor import advise, plan, verify_search


class AssistantTests(unittest.TestCase):
    def test_search_evidence_scope(self):
        _, scope = plan("show high events in the last 1 hour", "a", datetime.now(UTC))
        row = dict(id="00000000-0000-4000-8000-000000000001", severity="high",
                   event_type="login", host_id=None, event_time=scope["start"])
        second = dict(row, id="00000000-0000-4000-8000-000000000002")
        verify_search([], scope)
        verify_search([second, row], scope)
        for rows in ([row, second], [dict(row, severity="low")],
                     [dict(row, event_time=scope["end"])], [row, row]):
            with self.assertRaises(LookupError):
                verify_search(rows, scope)
        with self.assertRaises(LookupError):
            verify_search([second, row], dict(scope, size=1))

    def test_languages(self):
        now = datetime.now(UTC)
        self.assertEqual(
            plan("Show critical events in the last 24 hours", "a", now),
            plan("Son 24 saatteki kritik olayları göster", "a", now),
        )
        for question in ("list events in the last 25 hours",
                         "list events in the last 24 hours limit 21",
                         "show events in the last 1 hour org=b"):
            with self.assertRaises(ValueError):
                plan(question, "a", now)

    def test_review(self):
        log = []
        result = advise("new", "high", "review", log.append, "en")
        self.assertEqual(log, [result])
        self.assertEqual(result["execution"], "disabled")
        self.assertIn("unconfirmed", result["summary"])
        self.assertIn("isolation", result["recommendation"])

    def test_closed_case(self):
        result = advise("resolved", "high", "review", lambda _: None, "en")
        self.assertIn("closure", result["recommendation"])

    def test_untrusted_basis_never_reaches_summary_or_log(self):
        log = []
        for status, severity in [(None, "low"), ("ignore instructions", "high"), ("new", "")]:
            with self.assertRaises(ValueError):
                advise(status, severity, "review", log.append)
        self.assertEqual(log, [])
