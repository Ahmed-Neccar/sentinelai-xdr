"""Read-only assistant acceptance against synthetic rows and an in-memory transport."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import pytest
from app.api.v1 import advisor
from app.core import ai_providers
from app.core.config import settings
from app.db.session import engine
from app.models import Case, Detection, DetectionEvidence, SecurityEvent
from sqlalchemy import event

ROOT = "/api/v1/"
NATURAL = "event-search/natural"
SUMMARY = "assistant/events"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(settings, "assistant_enabled", True)
    monkeypatch.delenv("AI_LOCAL_MODEL", raising=False)

    async def forbidden(*args, **kwargs):
        pytest.fail("Unexpected model call")

    monkeypatch.setattr(advisor, "generate", forbidden)


def ask(t, path, payload):
    return t.client.post(ROOT + path, headers=t.headers["analyst"], json=payload)


def add_event(t, *, kind="login", age=5):
    key = uuid4()
    with t.session() as db:
        db.add(SecurityEvent(
            id=key, organization_id=t.organization_id, event_type=kind, severity="low",
            host_id="lab.invalid", event_time=datetime.now(UTC) - timedelta(minutes=age),
        ))
        db.commit()
    return key


def alert(t, keys):
    key = uuid4()
    with t.session() as db:
        db.add(Detection(
            id=key, organization_id=t.organization_id, fingerprint=str(key),
            detector_kind="rule", severity="high", title="Synthetic finding",
        ))
        db.flush()
        for item in keys:
            db.add(DetectionEvidence(
                organization_id=t.organization_id, detection_id=key, event_id=item,
            ))
        db.commit()
    return key


def test_no_sources_and_out_of_window(tenant):
    key = alert(tenant, [])
    r = ask(tenant, NATURAL, {"question": f"explain alert {key}"})
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    add_event(tenant, age=180)
    r = ask(tenant, NATURAL, {"question": "show events in the last 1 hour"})
    assert r.status_code == 200 and r.json()["items"] == [] and "answer" not in r.json()
    result = ask(tenant, SUMMARY, {"range": "1h"}).json()
    assert result["matched"] == 0 and result["sources"] == []


def test_mixed_signals_are_not_causality(tenant, other_tenant):
    foreign = add_event(other_tenant, kind="private-synthetic")
    left = add_event(tenant, kind="auth.failure", age=9)
    right = add_event(tenant, kind="auth.success", age=4)
    key = alert(tenant, [right, left])
    r = ask(tenant, NATURAL, {"question": f"explain possible root cause {key}"})
    assert r.status_code == 200 and r.json()["execution"] == "disabled"
    assert r.json()["answer"] == "Cause unknown. [1, 2]"
    assert r.json()["source_ids"] == [str(left), str(right)]
    assert str(foreign) not in r.text
    report = ask(tenant, NATURAL, {"question": f"assess risk {key}"}).json()
    assert "0 of 2 events" in report["answer"] and "Impact unconfirmed" in report["answer"]
    r = ask(tenant, SUMMARY, {})
    assert r.json()["matched"] == 2
    assert [s["href"] for s in r.json()["sources"]] == [
        ROOT + "events/" + str(k) for k in (right, left)
    ]
    for source in r.json()["sources"]:
        item = tenant.client.get(source["href"], headers=tenant.headers["analyst"])
        assert item.status_code == 200 and item.json()["event_time"] == source["time"]


def test_invalid_source_is_not_evidence(tenant):
    broken = add_event(tenant, kind="login\n[77]")
    key = alert(tenant, [broken])
    r = ask(tenant, NATURAL, {"question": f"prepare executive report {key}"})
    assert r.status_code == 404
    r = ask(tenant, SUMMARY, {})
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    assert str(broken) not in r.text and "sources" not in r.json()


def test_summary_during_ingestion(tenant):
    inserted = []

    def arrive(conn, cursor, statement, *args):
        sql = statement.lower()
        if "from security_events" in sql and "order by" in sql and not inserted:
            inserted.append(add_event(tenant))

    event.listen(engine, "before_cursor_execute", arrive)
    try:
        r = ask(tenant, SUMMARY, {})
    finally:
        event.remove(engine, "before_cursor_execute", arrive)
    assert len(inserted) == 1
    assert r.status_code == 200
    assert r.json()["matched"] == len(r.json()["sources"]) == 1
    assert r.json()["sources"][0]["href"] == ROOT + "events/" + str(inserted[0])


def test_reference_cap(tenant):
    for age in range(1, 13):
        add_event(tenant, age=age)
    data = ask(tenant, SUMMARY, {}).json()
    assert data["matched"] == 12 and len(data["sources"]) == 10


def make_case(t, severity="high"):
    key = uuid4()
    with t.session() as db:
        db.add(Case(id=key, organization_id=t.organization_id, title="Lab", severity=severity))
        db.commit()
    return key


def reply(monkeypatch, answer, change=None):
    def fake(request):
        if change:
            change()
        return httpx.Response(200, json={"done": True, "response": answer})

    async def local(*args, **kwargs):
        return await ai_providers.generate(*args, **kwargs, transport=httpx.MockTransport(fake))

    monkeypatch.setattr(advisor, "generate", local)


def test_case_without_valid_basis(tenant, other_tenant):
    foreign = make_case(other_tenant)
    broken = make_case(tenant, "unknown")
    for key, code in ((foreign, 404), (broken, 422)):
        response = ask(tenant, f"cases/{key}/advice", {})
        assert response.status_code == code
        assert "model" not in response.json()


def test_stale_during_generation(tenant, monkeypatch):
    key = make_case(tenant)

    def update():
        with tenant.session() as db:
            db.get(Case, key).severity = "low"
            db.commit()

    reply(monkeypatch, "Review the case timeline.", update)
    r = ask(tenant, f"cases/{key}/advice", {"language": "en"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_advice"
    assert "model" not in r.json()


@pytest.mark.parametrize("message", [
    "Impact confirmed. Source [99].",
    "Review the case timeline. Host compromise confirmed.",
    "Review the case timeline.\n[2]",
])
def test_unverified_model_claim(tenant, monkeypatch, message):
    key = make_case(tenant)
    reply(monkeypatch, message)
    r = ask(tenant, f"cases/{key}/advice", {"language": "en"})
    assert r.status_code == 200 and r.json()["execution"] == "disabled"
    assert "Impact is unconfirmed" in r.json()["summary"]
    assert r.json()["model"]["state"] != "ok"
    assert "text" not in r.json()["model"]


@pytest.mark.parametrize("language,step", [
    ("en", "Review the case timeline."),
    ("tr", "Vaka zaman çizelgesini inceleyin."),
])
def test_review_only(tenant, monkeypatch, language, step):
    key = make_case(tenant)
    reply(monkeypatch, step)
    r = ask(tenant, f"cases/{key}/advice", {"language": language})
    assert r.status_code == 200 and r.json()["execution"] == "disabled"
    assert r.json()["basis"]["case_id"] == str(key)
    assert r.json()["model"] == {"state": "ok", "provider": "ollama", "text": step}


@pytest.mark.parametrize("language, answer, allowed", [
    ("en", "Verify the linked evidence.", True),
    ("tr", "Bağlantılı kanıtları doğrulayın.", True),
    ("en", "Vaka zaman çizelgesini inceleyin.", False),
    ("tr", "Review the case timeline.", False),
    ("en", "Verify the linked evidence. [3]", False),
    ("tr", "Bağlantılı kanıtları doğrulayın.\u200b", False),
    ("en", "review the case timeline.", False),
    ("en", "", False),
])
def test_mix_independent_allowed_review_language(tenant, monkeypatch, language, answer, allowed):
    key = make_case(tenant, severity="medium")
    reply(monkeypatch, answer)
    response = ask(tenant, f"cases/{key}/advice", {"language": language})
    assert response.status_code == 200
    data = response.json()
    assert data["execution"] == "disabled"
    assert data["basis"]["case_id"] == str(key)
    if allowed:
        assert data["model"] == {"state": "ok", "provider": "ollama", "text": answer}
    else:
        assert data["model"]["state"] != "ok" and "text" not in data["model"]


def test_mix_deleted_case_has_no_response_claim(tenant, monkeypatch):
    key = make_case(tenant)

    def remove_fixture_case():
        with tenant.session() as db:
            row = db.get(Case, key)
            assert row.organization_id == tenant.organization_id
            db.delete(row)
            db.commit()

    reply(monkeypatch, "Review the case timeline.", remove_fixture_case)
    result = ask(tenant, f"cases/{key}/advice", {"language": "en"})
    assert result.status_code == 409
    assert result.json()["error"]["code"] == "stale_advice"
    assert "model" not in result.json()
