"""AI-05 independent read acceptance, disposable CI PostgreSQL only."""

import csv
from datetime import UTC, datetime, timedelta
from io import StringIO
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID, uuid4

from app.core.config import settings
from app.core.security import create_access_token, decode_token
from app.detection.ml import status
from app.models.entities import (
    Detection,
    DetectionEvidence,
    ModelEvaluation,
    ModelVersion,
    SecurityEvent,
    User,
    UserRole,
)
from sqlalchemy import select, text

API = "/api/v1"
ROLES = ("administrator", "analyst", "auditor")


def read(t, headers, path, payload=None, expected=200, code=None):
    response = t.client.request(
        "GET" if payload is None else "POST",
        API + path,
        headers=headers,
        json=payload,
    )
    assert response.status_code == expected, (path, expected, response.status_code)
    if code:
        assert response.json()["error"]["code"] == code, path
    return response


def prepare(t, n):
    org = t.organization_id
    marker = "ai05-" + org.hex
    events = [uuid4() for _ in range(n)]
    model, alert = uuid4(), uuid4()
    now = datetime.now(UTC)
    with t.session() as db:
        assert db.get_bind().dialect.name == "postgresql"
        assert db.scalar(text("SELECT current_user")) == "sentinel_runtime"
        assert db.scalar(text(
            "SELECT NOT (rolsuper OR rolbypassrls) FROM pg_roles WHERE rolname=current_user"
        ))
        for i, key in enumerate(events):
            db.add(SecurityEvent(
                organization_id=org, id=key, host_id=marker,
                event_type="auth.failure", severity="high",
                event_time=now - timedelta(minutes=2 + i),
            ))
        db.add(ModelVersion(
            organization_id=org, id=model, name=marker, version="ai05",
            algorithm="synthetic", preprocessing_version="1", dataset_version="1",
        ))
        db.add(Detection(
            organization_id=org, id=alert, fingerprint=marker,
            detector_kind="rule", title=marker, severity="high",
        ))
        db.flush()
        db.add(ModelEvaluation(
            organization_id=org, model_version_id=model,
            metrics={"independent_count": n},
        ))
        for key in events[:2]:
            db.add(DetectionEvidence(organization_id=org, detection_id=alert, event_id=key))
        db.commit()
    saved = {}
    for name, role, shared in (
        ("shared", "analyst", True),
        ("analyst", "analyst", False),
        ("administrator", "administrator", False),
    ):
        r = read(t, t.headers[role], "/saved-searches", {
            "name": marker + "-" + name,
            "criteria": {"range": "all", "severity": "high"},
            "shared": shared,
        }, expected=201)
        saved[name] = r.json()["id"]
    return SimpleNamespace(
        org=org, marker=marker, events=list(map(str, events)),
        model=str(model), alert=str(alert), saved=saved,
    )


def surface(x):
    return [
        ("/dashboard/summary", None),
        ("/reports/summary", None),
        ("/reports/summary?format=csv", None),
        ("/event-search", {"range": "all"}),
        ("/event-window", None),
        ("/events/" + x.events[0], None),
        ("/saved-searches", None),
        ("/saved-searches/" + x.saved["shared"] + "/run", {}),
        ("/saved-searches/" + x.saved["analyst"] + "/run", {}),
        ("/saved-searches/" + x.saved["administrator"] + "/run", {}),
        ("/event-search/natural", {"question": "show events in the last 1 hour"}),
        ("/event-search/natural", {"question": "assess risk " + x.alert}),
        ("/assistant/events", {"range": "all"}),
        ("/ml/status", None),
        ("/models", None),
        ("/models/" + x.model, None),
        ("/models/" + x.model + "/evaluation", None),
    ]


def visible(t, x, y, role):
    h = t.headers[role]

    def get(path, payload=None):
        response = read(t, h, path, payload)
        for sentinel in [y.marker, y.alert, y.model, *y.events, *y.saved.values()]:
            assert sentinel not in response.text, path
        return response

    for route in ("/dashboard/summary", "/reports/summary"):
        body = get(route).json()
        assert (body["event_count"], body["detection_count"]) == (len(x.events), 1)
    csv_response = get("/reports/summary?format=csv")
    assert csv_response.headers["content-type"].startswith("text/csv")
    counts = dict(csv.reader(StringIO(csv_response.text)))
    assert int(counts["event_count"]) == len(x.events)
    assert int(counts["detection_count"]) == 1
    for route, payload in (
        ("/event-search", {"range": "all"}),
        ("/event-window", None),
        ("/event-search/natural", {"question": "show events in the last 1 hour"}),
        ("/saved-searches/" + x.saved["shared"] + "/run", {}),
    ):
        assert [row["id"] for row in get(route, payload).json()["items"]] == x.events
    # Interleave tenant requests with explicit foreign marker, ID and owner checks.
    # The response echoes caller-supplied criteria; only matched rows are data.
    empty = read(t, h, "/event-search", {"range": "all", "query": y.marker}).json()
    assert empty["criteria"]["query"] == y.marker
    assert empty["total"] == 0 and empty["items"] == []
    assert get("/events/" + x.events[0]).json()["host_id"] == x.marker
    saved = {row["id"]: row["owned"] for row in get("/saved-searches").json()["items"]}
    expected = {x.saved["shared"]: role == "analyst"}
    if role in ("analyst", "administrator"):
        expected[x.saved[role]] = True
    assert saved == expected
    for owner in ("analyst", "administrator"):
        path = "/saved-searches/" + x.saved[owner] + "/run"
        if owner == role:
            assert get(path, {}).json()["total"] == len(x.events)
        else:
            read(t, h, path, {}, 404, "not_found")
    report = get("/event-search/natural", {"question": "assess risk " + x.alert}).json()
    assert report["source_ids"] == x.events[:2][::-1]
    assert report["execution"] == "disabled"
    assist = get("/assistant/events", {"range": "all"}).json()
    assert assist["matched"] == len(x.events)
    assert [s["href"] for s in assist["sources"]] == [API + "/events/" + i for i in x.events]
    ml = get("/ml/status").json()
    assert ml["version"] == x.marker and ml["status"] == "loaded"
    assert [m["id"] for m in get("/models").json()] == [x.model]
    assert get("/models/" + x.model).json()["name"] == x.marker
    evaluation = get("/models/" + x.model + "/evaluation").json()
    assert evaluation["metrics"] == {"independent_count": len(x.events)}
    for route, payload in [
        ("/events/" + y.events[0], None),
        ("/models/" + y.model, None),
        ("/models/" + y.model + "/evaluation", None),
        ("/event-search/natural", {"question": "assess risk " + y.alert}),
        *[("/saved-searches/" + key + "/run", {}) for key in y.saved.values()],
    ]:
        response = read(t, h, route, payload, 404, "not_found")
        assert y.marker not in response.text


def denied(t, x, y, headers, expected, code):
    for route, payload in surface(x) + [
        ("/events/" + y.events[0], None),
        ("/models/" + y.model, None),
        ("/models/" + y.model + "/evaluation", None),
        ("/event-search/natural", {"question": "assess risk " + y.alert}),
        ("/saved-searches/" + y.saved["shared"] + "/run", {}),
    ]:
        read(t, headers, route, payload, expected, code)


def claims(headers):
    return decode_token(headers["Authorization"].split()[1])


def mint(c, roles):
    return {"Authorization": "Bearer " + create_access_token(
        user_id=UUID(c["sub"]), organization_id=UUID(c["org"]),
        roles=roles, token_version=c["tv"], session_id=UUID(c["sid"]),
    )}


def credentials(t, x, y):
    denied(t, x, y, {}, 401, "unauthenticated")
    denied(t, x, y, {"Authorization": "Bearer invalid"}, 401, "invalid_token")
    analyst = t.headers["analyst"]
    c = claims(analyst)
    with patch.object(settings, "access_token_minutes", -5):
        expired = mint(c, ["analyst"])
    denied(t, x, y, expired, 401, "token_expired")
    r = t.client.delete(API + "/auth/sessions/" + c["sid"], headers=analyst)
    assert r.status_code == 200
    denied(t, x, y, analyst, 401, "token_revoked")
    auditor, administrator = t.headers["auditor"], t.headers["administrator"]
    auditor_claims = claims(auditor)
    with t.session() as db:
        user = db.scalar(select(User).where(User.id == UUID(auditor_claims["sub"])))
        link = db.scalars(select(UserRole).where(UserRole.user_id == user.id)).one()
        db.delete(link)
        admin = db.scalar(select(User).where(User.id == UUID(claims(administrator)["sub"])))
        admin.token_version += 1
        db.commit()
    denied(t, x, y, auditor, 403, "forbidden")
    # Even a signed synthetic token with elevated claims must use persisted roles.
    denied(t, x, y, mint(auditor_claims, ["administrator"]), 403, "forbidden")
    denied(t, x, y, administrator, 401, "token_revoked")


def test_ai05_independent_read_scope(tenant, other_tenant, monkeypatch):
    monkeypatch.setattr(settings, "assistant_enabled", True)
    a, b = prepare(tenant, 3), prepare(other_tenant, 4)
    observed = []

    def shadow(events, org):
        assert events == []
        observed.append(org)
        return {"status": "empty", "model_version": {a.org: a.marker, b.org: b.marker}[org]}, []

    monkeypatch.setattr(status, "shadow", shadow)
    for role in ROLES:
        visible(tenant, a, b, role)
        visible(other_tenant, b, a, role)
    assert observed == [a.org, b.org] * 3
    # Direct unfiltered query through runtime role must still obey tenant scope.
    for t, x in ((tenant, a), (other_tenant, b)):
        with t.session() as db:
            ids = set(map(str, db.scalars(text("SELECT id FROM security_events")).all()))
            assert ids == set(x.events)
    credentials(tenant, a, b)
    assert observed == [a.org, b.org] * 3
    visible(other_tenant, b, a, "analyst")
    assert observed[-1] == b.org
    credentials(other_tenant, b, a)
    assert observed == [a.org, b.org] * 3 + [b.org]
