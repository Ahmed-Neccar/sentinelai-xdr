from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from app.api.v1.event_search import EventSearch, search
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import Session


def test_saved_search_is_scoped_and_stable():
    with Session(create_engine("sqlite://")) as db:
        db.connection().exec_driver_sql(
            "create table security_events (id text, organization_id text, host_id text, "
            "event_type text, severity text, event_time datetime)"
        )
        stamp = (datetime.now(UTC) - timedelta(hours=1)).replace(tzinfo=None).isoformat(" ")
        for i in range(1, 5):
            db.connection().exec_driver_sql(
                "insert into security_events values(?, ?, 'pc_1', 'login', 'low', ?)",
                (
                    UUID(int=i).hex,
                    UUID(int=1 if i < 4 else 2).hex,
                    "2020-01-01 00:00:00.000000" if i == 3 else stamp,
                ),
            )
        criteria = EventSearch(host="pc_1", query="_")
        restored = EventSearch.model_validate_json(criteria.model_dump_json())
        actor = SimpleNamespace(organization_id=UUID(int=1))
        pages = [search(restored, db, actor, page=p, size=1) for p in (1, 2)]
        assert pages[0]["total"] == 2
        assert [p["items"][0]["id"].int for p in pages] == [2, 1]


@pytest.mark.parametrize(
    "bad",
    [{"organization_id": "x"}, {"range": "fixed"}, {"start": "2026-01-01"}, {"order": "random"}],
)
def test_reject_unsafe_or_ambiguous_search(bad):
    with pytest.raises(ValidationError):
        EventSearch(**bad)


def test_source_counts_preserve_unknowns():
    from app.api.v1.connectors import _counts

    assert _counts({"duplicates": 0, "accepted": 3, "secret": "hidden"}) == {
        "duplicates": 0,
        "accepted": 3,
        "quarantined": None,
    }


def test_rule_preview_and_revert(monkeypatch):
    from unittest.mock import Mock

    from app.api.v1 import detections as api
    from app.core.errors import AppError

    rule = SimpleNamespace(
        rule_id="test",
        current_version=2,
        versions=[
            SimpleNamespace(version=i, severity="low", spec={"threshold": i}) for i in (1, 2)
        ],
    )
    db = Mock()
    db.scalar.return_value = rule
    actor = SimpleNamespace(id=UUID(int=3), organization_id=UUID(int=1))
    audit = Mock()
    monkeypatch.setattr(api, "write_audit", audit)
    args = (UUID(int=2), api.VersionSelection(expected_current=2, target=1), db, actor)
    assert api.preview_version(*args)["changed_fields"] == ["threshold"]
    assert rule.current_version == 2
    api.activate_version(*args)
    assert rule.current_version == 1
    db.commit.assert_called_once()
    audit.assert_called_once()
    with pytest.raises(AppError):
        api.activate_version(*args)


def test_ml_off_before_artifact_access(monkeypatch):
    from app.detection.ml import infer

    monkeypatch.setattr(infer.settings, "ml_scoring_enabled", False)
    monkeypatch.setattr(infer, "Path", lambda _: pytest.fail("disabled model accessed disk"))
    assert infer.score_events([{}]) == []


def test_assistant_disabled_and_scoped(tenant, other_tenant, monkeypatch):
    from app.core.config import settings
    from app.models import SecurityEvent

    path = "/api/v1/assistant/events"
    now = datetime.now(UTC)

    def seed(owner, minute, kind="login"):
        key = uuid4()
        stamp = now - timedelta(minutes=minute)
        with owner.session() as db:
            db.add(SecurityEvent(
                id=key, organization_id=owner.organization_id, event_time=stamp,
                host_id="shared.invalid", event_type=kind, severity="low",
                raw_payload={"detail": "private"},
            ))
            db.commit()
        return key, stamp

    def summary(owner, **filters):
        return owner.client.post(path, headers=owner.headers["analyst"], json=filters)

    foreign, _ = seed(other_tenant, 1)
    local = [seed(tenant, minute) for minute in range(2, 13)]
    monkeypatch.setattr(settings, "assistant_enabled", False)
    disabled = summary(tenant)
    assert disabled.status_code == 404 and disabled.json()["error"]["code"] == "disabled"

    monkeypatch.setattr(settings, "assistant_enabled", True)
    response = summary(tenant)
    assert response.status_code == 200
    result = response.json()
    assert result["matched"] == 11
    assert [(s["href"], datetime.fromisoformat(s["time"])) for s in result["sources"]] == [
        (f"/api/v1/events/{key}", stamp) for key, stamp in local[:10]
    ]
    assert str(foreign) not in response.text and "private" not in response.text
    assert tenant.client.get(
        f"/api/v1/events/{foreign}", headers=tenant.headers["analyst"]
    ).status_code == 404

    broken, _ = seed(tenant, 1, "login\n[77]")
    rejected = summary(tenant)
    assert rejected.status_code == 404 and rejected.json()["error"]["code"] == "not_found"
    assert "sources" not in rejected.json() and str(broken) not in rejected.text
    recovered = summary(tenant, type="login")
    assert recovered.status_code == 200
    assert recovered.json()["sources"] == result["sources"]
    own = summary(other_tenant)
    assert own.status_code == 200 and own.json()["matched"] == 1
    assert own.json()["sources"][0]["href"] == f"/api/v1/events/{foreign}"


def test_http_role_boundaries():
    from app.api.deps import get_current_user, get_db
    from app.api.v1 import connectors, detections, event_search
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app = FastAPI()
    for module in (connectors, detections, event_search):
        app.include_router(module.router)
    app.dependency_overrides[get_db] = lambda: None
    actor = SimpleNamespace(roles=["ingestion_service"])
    app.dependency_overrides[get_current_user] = lambda: actor
    client = TestClient(app)
    for path in ("/event-search", "/assistant/events"):
        assert client.post(path, json={}).status_code == 403
    actor.roles = ["auditor"]
    assert client.get(f"/cloud-connectors/{UUID(int=1)}/health").status_code == 403
    actor.roles = ["analyst"]
    for operation in ("activate", "preview"):
        response = client.post(
            f"/rules/{UUID(int=1)}/{operation}", json={"expected_current": 2, "target": 1}
        )
        assert response.status_code == 403
