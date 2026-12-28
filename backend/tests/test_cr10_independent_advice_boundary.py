"""Independent synthetic CR10 acceptance; no socket, model, provider or database."""

import json
from types import SimpleNamespace
from uuid import UUID

import httpx
import pytest
from app.api.v1 import advisor
from app.core import ai_providers

CASE = UUID("00000000-0000-4000-8000-000000000410")
ACTOR = UUID("00000000-0000-4000-8000-000000000411")
ORG = UUID("00000000-0000-4000-8000-000000000412")

# Closed expected strings are an independent oracle, not imported REVIEW_STEPS.
WORDS = {
    "en": (
        "Verify the linked evidence.",
        "Case status resolved, severity medium. Impact is unconfirmed.",
        "Review the closure reason and check for new evidence.",
    ),
    "tr": (
        "Bağlantılı kanıtları doğrulayın.",
        "Vaka durumu resolved, önem seviyesi medium. Etki doğrulanmadı.",
        "Kapanış gerekçesini inceleyin ve yeni kanıt olup olmadığını kontrol edin.",
    ),
}


class ReadLedger:
    """In-memory case read and transaction ordering; no persistent database."""

    def __init__(self):
        self.case = SimpleNamespace(status="resolved", severity="medium")
        self.events = []

    def scalar(self, _query):
        self.events.append("read")
        return self.case

    def commit(self):
        self.events.append("commit")


def observe(monkeypatch, language, response):
    db = ReadLedger()
    actor = SimpleNamespace(id=ACTOR, organization_id=ORG, roles=["analyst"])
    entries = []
    requests = []
    allowed, summary, recommendation = WORDS[language]

    def audit(session, **entry):
        assert session is db
        db.events.append(entry["action"])
        entries.append(entry)

    def reply(request):
        db.events.append("stub")
        requests.append(request)
        assert request.method == "POST"
        assert request.url.path == "/api/generate"
        assert "authorization" not in request.headers
        body = json.loads(request.content)
        assert body["stream"] is False
        assert json.loads(body["prompt"]) == {"status": "resolved", "severity": "medium"}
        assert allowed in body["system"]
        assert str(CASE) not in request.content.decode()
        assert str(ACTOR) not in request.content.decode()
        assert str(ORG) not in request.content.decode()
        return response

    transport = httpx.MockTransport(reply)
    actual_client = httpx.AsyncClient

    def guarded_client(**kwargs):
        # Fail closed if generate ever tries to leave the in-memory transport.
        assert kwargs["transport"] is transport
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        return actual_client(**kwargs)

    async def offline_generate(provider, status, severity, lang, *, admin=False):
        assert (provider, status, severity, lang, admin) == (
            "ollama", "resolved", "medium", language, False
        )
        return await ai_providers.generate(
            provider, status, severity, lang, admin=admin, transport=transport
        )

    async def no_cloud():
        pytest.fail("Cloud quota must not be touched in this synthetic fixture")

    with monkeypatch.context() as env:
        env.setenv("AI_LOCAL_MODEL", ai_providers.Ollama.model)
        env.setattr(ai_providers.httpx, "AsyncClient", guarded_client)
        env.setattr(ai_providers, "reserve_cloud_call", no_cloud)
        env.setattr(advisor, "generate", offline_generate)
        env.setattr(advisor, "write_audit", audit)
        env.setattr(advisor, "client_ip", lambda _: None)
        result = advisor.advice(
            CASE, advisor.Decision(language=language), db, actor, object()
        )

    # Demonstrate immutable rule advice and two separately committed audit entries.
    assert len(requests) == 1
    assert db.events == [
        "read", "case.advice.review", "commit", "stub", "read", "case.advice.model", "commit"
    ]
    model = result["model"]
    expected_basis = {
        "case_id": str(CASE), "status": "resolved", "severity": "medium", "policy": "v1"
    }
    assert {key: value for key, value in result.items() if key != "model"} == {
        "summary": summary,
        "recommendation": recommendation,
        "basis": expected_basis,
        "decision": "review",
        "execution": "disabled",
    }
    assert entries == [
        {
            "actor_id": ACTOR,
            "action": f"case.advice.{decision}",
            "target_type": "case",
            "target_id": str(CASE),
            "details": {"decision": decision, "provider": "ollama", "state": state},
            "ip_address": None,
        }
        for decision, state in (("review", "requested"), ("model", model["state"]))
    ]
    return model


@pytest.mark.parametrize("language", ["tr", "en"])
def test_contradiction_never_becomes_successful_advice(monkeypatch, language):
    step = WORDS[language][0]
    # Unlike the product tests, distinguish error-field presence from truthiness
    # and noncanonical termination values from an explicitly successful stop.
    variants = [
        ("null-error", {"error": None, "done_reason": "stop"}),
        ("false-error", {"error": False, "done_reason": "stop"}),
        ("empty-error", {"error": "", "done_reason": "stop"}),
        ("unexpected-reason", {"done_reason": "timeout"}),
        ("upper-case-reason", {"done_reason": "STOP"}),
        ("object-reason", {"done_reason": {"reason": "stop"}}),
        ("zero-reason", {"done_reason": 0}),
    ]
    observed = []
    for name, extra in variants:
        envelope = {"done": True, "response": step, **extra}
        model = observe(monkeypatch, language, httpx.Response(200, json=envelope))
        observed.append((name, model))
    assert observed == [
        (name, {"provider": "ollama", "state": "invalid"}) for name, _ in variants
    ]


@pytest.mark.parametrize("language", ["tr", "en"])
def test_valid_and_failed_controls_keep_the_rule_basis(monkeypatch, language):
    step = WORDS[language][0]
    # Legacy success and explicit stop, plus independent controls with absent text,
    # incomplete completion, non-allowlisted text and an unavailable stub.
    cases = [
        (200, {"done": True, "response": step}, "ok"),
        (200, {"done": True, "done_reason": "stop", "response": step}, "ok"),
        (200, {"done": True, "done_reason": "stop"}, "invalid"),
        (200, {"done": False, "done_reason": "stop", "response": step}, "invalid"),
        (200, {"done": True, "done_reason": "stop", "response": "Synthetic unverified."},
         "invalid"),
        (503, {"error": "synthetic internal detail"}, "unavailable"),
    ]
    for code, envelope, expected in cases:
        result = observe(monkeypatch, language, httpx.Response(code, json=envelope))
        assert result == {
            "provider": "ollama",
            "state": expected,
            **({"text": step} if expected == "ok" else {}),
        }
