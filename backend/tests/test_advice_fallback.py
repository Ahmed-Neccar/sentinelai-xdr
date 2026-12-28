"""Provider envelopes and evidence outcomes. No service or model is used."""

import unittest
from datetime import UTC, datetime
from unittest.mock import Mock, patch
from uuid import uuid4

import httpx
from app.api.v1 import advisor
from app.core import ai_providers


class AdviceFallback(unittest.TestCase):
    def review(self, language, response):
        db = Mock()
        db.scalar.return_value.status = "new"
        db.scalar.return_value.severity = "high"
        actor = Mock(id=uuid4(), organization_id=uuid4(), roles=["analyst"])
        case_id = uuid4()

        async def local(*args, **kwargs):
            return await ai_providers.generate(
                *args, **kwargs, transport=httpx.MockTransport(lambda _: response)
            )

        with (
            patch.object(advisor, "client_ip", return_value=None),
            patch.object(advisor, "write_audit") as audit,
            patch.object(advisor, "generate", local),
        ):
            result = advisor.advice(case_id, advisor.Decision(language=language), db, actor, Mock())
        self.assertEqual(result["basis"]["case_id"], str(case_id))
        self.assertEqual(result["execution"], "disabled")
        self.assertIn(
            "Etki doğrulanmadı" if language == "tr" else "Impact is unconfirmed", result["summary"]
        )
        self.assertEqual(audit.call_args.kwargs["details"]["state"], result["model"]["state"])
        return result

    def test_contradictory_completion_falls_back(self):
        for lang, steps in ai_providers.REVIEW_STEPS.items():
            for extra in (
                {"error": "synthetic failure"}, {"done_reason": "cancelled"},
                {"done_reason": None}, {"done_reason": ["stop"]}, {"done_reason": "length"},
            ):
                with self.subTest(lang=lang, extra=extra):
                    body = {"done": True, "response": steps[0], **extra}
                    result = self.review(lang, httpx.Response(200, json=body))
                    self.assertEqual(result["model"], {"provider": "ollama", "state": "invalid"})
                    self.assertNotIn("synthetic failure", str(result))

    def test_completion_and_unavailable_keep_same_rule_basis(self):
        for lang, steps in ai_providers.REVIEW_STEPS.items():
            failed = self.review(lang, httpx.Response(503))
            self.assertEqual(failed["model"], {"provider": "ollama", "state": "unavailable"})
            for extra in ({}, {"done_reason": "stop"}):
                body = {"done": True, "response": steps[1], **extra}
                result = self.review(lang, httpx.Response(200, json=body))
                self.assertEqual(result["model"], {
                    "provider": "ollama", "state": "ok", "text": steps[1],
                })
                self.assertEqual(result["recommendation"], failed["recommendation"])

    def test_unknown_cause_is_distinct_from_missing_evidence_and_invalid_question(self):
        key = uuid4()
        actor = Mock(organization_id=uuid4())
        db = Mock()
        db.get_bind.return_value.dialect.name = "synthetic"
        rows = db.execute.return_value.mappings.return_value.all
        row = dict(
            alert_id=key, id=uuid4(), severity="low", level="low", host_id=None,
            event_time=datetime.now(UTC), event_type="login", detector_kind="rule",
        )
        for prompt, unknown in (
            ("explain possible root cause", "Cause unknown."),
            ("olası kök nedeni açıkla", "Neden belirlenemedi."),
        ):
            question = advisor.Question(question=f"{prompt} {key}")
            rows.return_value = [row]
            result = advisor.natural(question, db, actor)
            self.assertEqual(result["answer"], unknown + " [1]")
            self.assertEqual(result["source_ids"], [str(row["id"])])
            for evidence in ([], [{}], [dict(row, alert_id=uuid4())], [dict(row, event_time=None)]):
                rows.return_value = evidence
                with self.assertRaises(advisor.AppError) as error:
                    advisor.natural(question, db, actor)
                self.assertEqual(error.exception.status_code, 404)
                self.assertEqual(error.exception.code, "not_found")
        with self.assertRaises(advisor.AppError) as error:
            advisor.natural(advisor.Question(question="unsupported"), db, actor)
        self.assertEqual(error.exception.status_code, 422)
