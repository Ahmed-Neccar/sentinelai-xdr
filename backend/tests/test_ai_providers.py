import asyncio
import json
import unittest
from unittest.mock import patch

import httpx
from app.core import ai_providers as ai


class Contracts(unittest.IsolatedAsyncioTestCase):
    async def test_hidden_model_text(self):
        def fake(request):
            return httpx.Response(200, json={"done": True, "response": "check\u202e[1]"})

        self.assertEqual(await self.call(fake), {"state": "invalid"})

    async def call(self, handler, provider="ollama", admin=False):
        return await ai.generate(
            provider,
            "synthetic@example.invalid",
            "high",
            "tr",
            admin=admin,
            transport=httpx.MockTransport(handler),
        )

    async def test_local(self):
        def fake(request):
            self.assertEqual(str(request.url), "http://127.0.0.1:11434/api/generate")
            self.assertNotIn("authorization", request.headers)
            body = json.loads(request.content)
            self.assertEqual(body["model"], "llama3.2:1b")
            self.assertFalse(body["stream"])
            self.assertEqual(body["options"]["num_predict"], 128)
            self.assertNotIn("synthetic", body["prompt"])
            self.assertIn("[masked]", body["prompt"])
            self.assertIn("Turkish", body["system"])
            self.assertEqual(json.loads(body["prompt"]), {"status": "[masked]", "severity": "high"})
            return httpx.Response(200, json={"done": True, "response": "check"})

        self.assertEqual(await self.call(fake), {"state": "ok", "text": "check"})

    async def test_cloud(self):
        def fake(request):
            self.assertEqual(str(request.url), "https://api.openai.com/v1/chat/completions")
            self.assertEqual(request.headers["authorization"], "Bearer synthetic")
            body = json.loads(request.content)
            self.assertFalse(body["store"])
            system, data = body["messages"]
            self.assertEqual(system["role"], "system")
            self.assertEqual(data["role"], "user")
            self.assertEqual(
                json.loads(data["content"]), {"status": "[masked]", "severity": "high"}
            )
            self.assertEqual(body["model"], "gpt-4o-mini")
            self.assertNotIn(b"synthetic", request.content)
            return httpx.Response(
                200, json={"choices": [{"finish_reason": "stop", "message": {"content": "check"}}]}
            )

        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(await self.call(self.fail, "cloud", True), {"state": "denied"})
            self.assertEqual(await self.call(self.fail, "unknown", True), {"state": "denied"})
            with patch.dict("os.environ", AI_ALLOW_CLOUD="1", AI_CLOUD_KEY="synthetic"):
                self.assertEqual(await self.call(self.fail, "cloud"), {"state": "denied"})
                self.assertEqual(await self.call(self.fail, "cloud", True), {"state": "denied"})
                with patch.object(ai, "reserve_cloud_call", return_value="ok"):
                    self.assertEqual((await self.call(fake, "cloud", True))["text"], "check")

    async def test_budget_denial_never_posts(self):
        with patch.dict("os.environ", AI_ALLOW_CLOUD="1", AI_CLOUD_KEY="synthetic"):
            for state in ("budget_unavailable", "budget_exhausted"):
                with patch.object(ai, "reserve_cloud_call", return_value=state):
                    self.assertEqual(await self.call(self.fail, "cloud", True), {"state": state})

    async def test_budget_counter(self):
        from unittest.mock import AsyncMock, MagicMock

        pipe = MagicMock()
        pipe.execute = AsyncMock(side_effect=[(1, True), (2, False), TimeoutError()])
        client = MagicMock()
        client.pipeline.return_value.__aenter__.return_value = pipe
        with (
            patch.dict("os.environ", AI_CLOUD_CALLS_PER_24H="1"),
            patch.object(ai.settings, "redis_url", "redis://localhost"),
            patch.object(ai.redis.Redis, "from_url") as factory,
        ):
            factory.return_value.__aenter__.return_value = client
            self.assertEqual(await ai.reserve_cloud_call(), "ok")
            self.assertEqual(await ai.reserve_cloud_call(), "budget_exhausted")
            self.assertEqual(await ai.reserve_cloud_call(), "budget_unavailable")
            client.pipeline.assert_called_with(transaction=True)
            pipe.expire.assert_called_with("sentinel:advisor:cloud:24h", 86400, nx=True)
        for raw in ("", "0", "-1", "1.0", "1000000"):
            with patch.dict("os.environ", AI_CLOUD_CALLS_PER_24H=raw):
                self.assertEqual(await ai.reserve_cloud_call(), "denied")

    async def test_local_model_selection(self):
        def fake(request):
            self.assertEqual(json.loads(request.content)["model"], "llama3.2:3b")
            return httpx.Response(200, json={"done": True, "response": "ok"})

        with patch.dict("os.environ", AI_LOCAL_MODEL="llama3.2:3b"):
            self.assertEqual((await self.call(fake))["state"], "ok")
        with patch.dict("os.environ", AI_LOCAL_MODEL="invalid"):
            self.assertEqual((await self.call(self.fail))["state"], "model_missing")

    async def test_failures(self):
        for code, content, expected in [
            (404, b"private", "model_missing"),
            (503, b"private", "unavailable"),
            (302, b"", "unavailable"),
            (200, b"{}", "invalid"),
            (200, b"x" * 16385, "oversize"),
        ]:

            def fake(request, code=code, content=content):
                return httpx.Response(
                    code, content=content, headers={"Location": "https://example.invalid"}
                )

            self.assertEqual(await self.call(fake), {"state": expected})

        async def slow(request):
            await asyncio.sleep(1)

        with patch.object(ai, "DEADLINE", 0.01):
            self.assertEqual(await self.call(slow), {"state": "timeout"})
        with ai._slots, ai._slots:
            self.assertEqual(await self.call(self.fail), {"state": "busy"})


class Route(unittest.TestCase):
    def test_case_changes_during_review(self):
        from unittest.mock import Mock
        from uuid import uuid4

        from app.api.v1 import advisor

        db = Mock()
        actor = Mock(organization_id=uuid4(), roles=[])
        for latest in (None, Mock(status="closed", severity="high")):
            db.scalar.side_effect = [Mock(status="new", severity="high"), latest]
            with (
                patch.object(advisor, "generate", return_value={"state": "ok"}),
                patch.object(advisor, "write_audit") as audit,
                self.assertRaises(advisor.AppError) as error,
            ):
                advisor.advice(uuid4(), advisor.Decision(), db, actor, Mock())
            self.assertEqual(error.exception.code, "stale_advice")
            self.assertEqual(audit.call_args.kwargs["details"]["state"], "stale")

    def test_audit(self):
        from unittest.mock import Mock
        from uuid import uuid4

        from app.api.v1 import advisor

        db = Mock()
        step = "Vaka zaman çizelgesini inceleyin."
        db.scalar.return_value.status = "new"
        db.scalar.return_value.severity = "high"
        actor = Mock(id=uuid4(), organization_id=uuid4(), roles=["analyst"])
        with (
            patch.object(advisor, "client_ip", return_value=None),
            patch.object(advisor, "write_audit") as audit,
            patch.object(
                advisor, "generate", return_value={"state": "ok", "text": step}
            ) as generate,
        ):
            result = advisor.advice(uuid4(), advisor.Decision(), db, actor, Mock())
            self.assertEqual(result["model"]["text"], step)
            self.assertFalse(generate.call_args.kwargs["admin"])
            self.assertEqual(audit.call_count, 2)
            self.assertEqual(
                audit.call_args.kwargs["details"],
                dict(decision="model", provider="ollama", state="ok"),
            )
            generate.reset_mock()
            audit.side_effect = RuntimeError()
            with self.assertRaises(RuntimeError):
                advisor.advice(uuid4(), advisor.Decision(), db, actor, Mock())
            generate.assert_not_called()

    def test_stale_feedback(self):
        from unittest.mock import Mock
        from uuid import uuid4

        from app.api.v1 import advisor

        db = Mock()
        db.scalar.return_value.status = "resolved"
        db.scalar.return_value.severity = "high"
        key = uuid4()
        payload = advisor.Decision(
            decision="accept", basis=dict(case_id=key, status="new", severity="high", policy="v1")
        )
        with self.assertRaises(advisor.AppError):
            advisor.advice(key, payload, db, Mock(organization_id=uuid4()), Mock())
        db.commit.assert_not_called()

    def test_feedback_requires_basis(self):
        from unittest.mock import Mock
        from uuid import uuid4

        from app.api.v1 import advisor

        db = Mock()
        db.scalar.return_value.status = "new"
        db.scalar.return_value.severity = "high"
        for decision in ("accept", "reject"):
            with self.assertRaises(advisor.AppError):
                advisor.advice(uuid4(), advisor.Decision(decision=decision), db, Mock(), Mock())
        db.commit.assert_not_called()
