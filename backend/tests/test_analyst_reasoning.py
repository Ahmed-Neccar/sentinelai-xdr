"""Offline, deterministic checks for evidence-only answers in both languages."""

import unittest
from datetime import UTC, datetime, timedelta
from uuid import UUID

from app.core.ai_reports import report

ALERT = str(UUID(int=1234))
START = datetime(2026, 1, 1, tzinfo=UTC)


def event(n, kind="auth.failure", *, host="demo", severity="low", time=None, level="low"):
    return dict(
        id=UUID(int=n), alert_id=ALERT, detector_kind="rule", level=level, severity=severity,
        host_id=host, event_type=kind,
        event_time=START + timedelta(seconds=n if time is None else time),
    )


def ask(prompt, *rows):
    result = report(f"{prompt} {ALERT}", "lab", lambda *_: list(rows))
    assert result["execution"] == "disabled"
    assert result["source_ids"] == [str(row["id"]) for row in rows[:50]]
    return result["answer"]


class AnalystReasoningTests(unittest.TestCase):
    def test_elevated_evidence_in_low_level_alert(self):
        for prompt, urgent, severity in [
            ("assess risk", "Urgent review", "severity low"),
            ("riski değerlendir", "Acil inceleme", "önem düzeyi low"),
            ("prepare executive report", "Urgent review", "risk low"),
            ("yönetici raporu hazırla", "Acil inceleme", "risk low"),
        ]:
            with self.subTest(prompt=prompt):
                answer = ask(prompt, event(1), event(2, severity="critical"), event(3))
                self.assertIn(urgent, answer)
                self.assertIn(severity, answer)
                self.assertIn("[2]", answer)

    def test_keep_alert_priority_when_events_are_low(self):
        self.assertIn("Urgent review", ask("assess risk", event(1, level="high")))
        self.assertIn("Routine review", ask("assess risk", event(1)))

    def test_cited_sequence_in_both_languages(self):
        for prompt, cue, uncertainty in [
            ("explain possible root cause", "same device", "same account"),
            ("olası kök nedeni açıkla", "aynı cihaz", "aynı hesap"),
            ("show timeline", "same device", "same account"),
            ("zaman çizelgesini göster", "aynı cihaz", "aynı hesap"),
        ]:
            with self.subTest(prompt=prompt):
                rows = [
                    event(1), event(2, host="OTHER"), event(3),
                    event(4, "auth.success"), event(5, "login"),
                ]
                answer = ask(prompt, *rows)
                self.assertIn("[1, 3, 4]", answer)
                self.assertIn(cue, answer.lower())
                self.assertIn(uncertainty, answer.lower())
                self.assertNotIn("OTHER", answer)

    def test_no_inferred_sequence_without_distinct_order_and_same_host(self):
        for rows in [
            [event(1), event(2), event(3, "auth.success", host="other")],
            [event(1, host=None), event(2, host=None), event(3, "auth.success", host=None)],
            [event(1), event(2), event(3, "auth.success", time=2)],
            [event(1), event(2, "auth.success"), event(3), event(4, "auth.success")],
            [event(1, "auth.success"), event(2), event(3)],
        ]:
            with self.subTest(rows=[r["id"] for r in rows]):
                self.assertNotIn("same device", ask("show timeline", *rows).lower())

    def test_never_draw_a_conclusion_from_row_51(self):
        rows = [event(i) for i in range(1, 51)] + [event(51, "auth.success", severity="critical")]
        self.assertIn("First 50 events only", ask("assess risk", *rows))
        self.assertNotIn("Urgent review", ask("assess risk", *rows))
        self.assertNotIn("same device", ask("show timeline", *rows).lower())

    def test_no_preferred_cause_when_two_patterns_tie(self):
        rows = [event(1), event(2), event(3, "login"), event(4, "login")]
        answer = ask("explain possible root cause", *rows)
        self.assertIn("Cause unknown.", answer)
        self.assertNotIn("incorrect credentials", answer)

    def test_equal_timestamp_tie_breaks_on_event_id(self):
        first, second = event(1), event(2, time=1)
        self.assertIn("[1]", ask("show timeline", first, second))
        with self.assertRaises(LookupError):
            ask("show timeline", second, first)
