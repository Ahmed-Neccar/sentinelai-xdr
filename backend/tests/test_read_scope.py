"""Read API acceptance on two disposable PostgreSQL organizations."""

import csv
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID, uuid4

from sqlalchemy import select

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

API = "/api/v1"


def seed(t, count):
    org = t.organization_id
    mark = f"lab-{org.hex}"
    ids = [uuid4() for _ in range(count)]
    model, alert = uuid4(), uuid4()
    with t.session() as db:
        for i, key in enumerate(ids):
            db.add(SecurityEvent(
                organization_id=org, id=key, host_id=mark, event_type="login",
                event_time=datetime.now(UTC) - timedelta(minutes=i + 1), severity="high",
            ))
        db.add(ModelVersion(
            organization_id=org, id=model, name=mark, version="1", algorithm="synthetic",
            preprocessing_version="1", dataset_version="1",
        ))
        db.add(Detection(
            organization_id=org, id=alert, fingerprint=mark, detector_kind="rule",
            title=mark, severity="high",
        ))
        db.flush()
        db.add(ModelEvaluation(organization_id=org, model_version_id=model, metrics={"n": count}))
        db.add(DetectionEvidence(organization_id=org, detection_id=alert, event_id=ids[0]))
        db.commit()

    def save(shared):
        r = t.client.post(
            API + "/saved-searches", headers=t.headers["analyst"],
            json={"name": mark, "shared": shared, "criteria": {"range": "all"}},
        )
        assert r.status_code == 201
        return r.json()["id"]

    return SimpleNamespace(
        mark=mark, events=list(map(str, ids)), model=str(model), alert=str(alert),
        shared=save(True), private=save(False), org=org,
    )


def routes(x):
    return {
        "/dashboard/summary": None,
        "/reports/summary": None,
        "/reports/summary?format=csv": None,
        "/event-search": {},
        "/event-window": None,
        f"/events/{x.events[0]}": None,
        "/saved-searches": None,
        f"/saved-searches/{x.shared}/run": {},
        "/event-search/natural": {"question": "show events in the last 1 hour"},
        "/assistant/events": {},
        "/ml/status": None,
        "/models": None,
        f"/models/{x.model}": None,
        f"/models/{x.model}/evaluation": None,
    }


def call(t, headers, path, body, expected=200, code=None):
    r = t.client.request(
        "GET" if body is None else "POST", API + path, headers=headers, json=body,
    )
    assert r.status_code == expected, (path, expected, r.status_code)
    if code:
        assert r.json()["error"]["code"] == code, path
    return r


def audit_reads(t, x, y, role):
    headers = t.headers[role]
    data = {}
    for path, body in routes(x).items():
        r = call(t, headers, path, body)
        for marker in (y.mark, y.model, y.alert, y.shared, y.private, *y.events):
            assert marker not in r.text, path
        if path.endswith("csv"):
            rows = dict(csv.reader(r.text.splitlines()))
            assert int(rows["event_count"]) == len(x.events)
            assert int(rows["detection_count"]) == 1
        else:
            data[path] = r.json()
    for path in ("/dashboard/summary", "/reports/summary"):
        assert data[path]["event_count"] == len(x.events)
        assert data[path]["detection_count"] == 1
    for path in (
        "/event-search", "/event-window", "/event-search/natural",
        f"/saved-searches/{x.shared}/run",
    ):
        assert [e["id"] for e in data[path]["items"]] == x.events
    assert data[f"/events/{x.events[0]}"]["host_id"] == x.mark
    searches = {item["id"] for item in data["/saved-searches"]["items"]}
    assert searches == ({x.shared, x.private} if role == "analyst" else {x.shared})
    assert data["/assistant/events"]["matched"] == len(x.events)
    assert [i["href"] for i in data["/assistant/events"]["sources"]] == [
        f"{API}/events/{key}" for key in x.events
    ]
    assert data["/ml/status"]["version"] == x.mark
    assert data["/ml/status"]["status"] == "loaded"
    assert [m["id"] for m in data["/models"]] == [x.model]
    assert data[f"/models/{x.model}"]["name"] == x.mark
    assert data[f"/models/{x.model}/evaluation"]["metrics"] == {"n": len(x.events)}
    for obj, expected in ((x, 200), (y, 404)):
        r = call(t, headers, "/event-search/natural",
                 {"question": f"assess risk {obj.alert}"}, expected)
        if expected == 200:
            assert r.json()["source_ids"] == x.events[:1]
            assert r.json()["execution"] == "disabled"
        else:
            assert r.json()["error"]["code"] == "not_found"
    for path, body in (
        (f"/models/{y.model}", None), (f"/models/{y.model}/evaluation", None),
        (f"/events/{y.events[0]}", None), (f"/saved-searches/{y.shared}/run", {}),
        (f"/saved-searches/{y.private}/run", {}),
    ):
        call(t, headers, path, body, 404, "not_found")
    private = f"/saved-searches/{x.private}/run"
    if role == "analyst":
        assert call(t, headers, private, {}).json()["total"] == len(x.events)
    else:
        call(t, headers, private, {}, 404, "not_found")


def denied(t, x, headers, expected, code):
    for path, body in routes(x).items():
        call(t, headers, path, body, expected, code)
    call(t, headers, "/event-search/natural", {"question": f"assess risk {x.alert}"},
         expected, code)


def test_two_tenant_read_matrix(tenant, other_tenant, monkeypatch):
    monkeypatch.setattr(settings, "assistant_enabled", True)
    a, b = seed(tenant, 1), seed(other_tenant, 2)

    def shadow(events, org):
        assert events == []
        return {"status": "empty", "model_version": {a.org: a.mark, b.org: b.mark}[org]}, []

    with patch.object(status, "shadow", side_effect=shadow) as runtime:
        for t, x, y in ((tenant, a, b), (other_tenant, b, a)):
            for role in ("administrator", "analyst", "auditor"):
                audit_reads(t, x, y, role)
        assert runtime.call_count == 6
        runtime.reset_mock()
        denied(tenant, a, {}, 401, "unauthenticated")
        analyst = tenant.headers["analyst"]
        claims = decode_token(analyst["Authorization"].split()[1])
        with patch.object(settings, "access_token_minutes", -5):
            expired = create_access_token(
                user_id=UUID(claims["sub"]), organization_id=a.org, roles=["analyst"],
                token_version=claims["tv"], session_id=UUID(claims["sid"]),
            )
        denied(tenant, a, {"Authorization": f"Bearer {expired}"}, 401, "token_expired")
        ended = tenant.client.delete(API + "/auth/sessions/" + claims["sid"], headers=analyst)
        assert ended.status_code == 200
        denied(tenant, a, analyst, 401, "token_revoked")
        with tenant.session() as db:
            auditor = db.scalar(select(User).where(User.email == tenant.emails["auditor"]))
            link = db.scalars(select(UserRole).where(UserRole.user_id == auditor.id)).one()
            db.delete(link)
            admin = db.scalar(select(User).where(User.email == tenant.emails["administrator"]))
            admin.token_version += 1
            db.commit()
        denied(tenant, a, tenant.headers["auditor"], 403, "forbidden")
        denied(tenant, a, tenant.headers["administrator"], 401, "token_revoked")
        runtime.assert_not_called()
        audit_reads(other_tenant, b, a, "analyst")
