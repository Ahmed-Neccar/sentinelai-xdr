"""CR-05 independent, ordinary local API contract; disposable PostgreSQL only.

The matrix is a hand-written expectation, not derived from authorization helpers.
No provider, model, capture, device, response execution or auth dependency override.
The conftest factory provisions a fresh pair of tenants per test; the extra sensor
identity is a synthetic local user, not a device registration. No credentials logged.
"""

from uuid import uuid4

import pytest
from app.models import AuditLog, Role
from sqlalchemy import select, text

API = "/api/v1"
ADMIN = "administrator"
ANALYST = "analyst"
AUDITOR = "auditor"
SENSOR = "ingestion_service"
READERS = {ADMIN, ANALYST, AUDITOR}
OPERATORS = {ADMIN, ANALYST}
ALL = READERS | {SENSOR}

# Existing documented role distinctions, including the non-analyst auditor and
# ingestion-only account. Read-only requests only; audit export is not in this table.
READ_MATRIX = (
    ("/auth/me", ALL),
    ("/auth/sessions", ALL),
    ("/events", READERS),
    ("/event-window", READERS),
    ("/detections", READERS),
    ("/rules", READERS),
    ("/hosts", READERS),
    ("/cases", READERS),
    ("/cases/responses/recent", READERS),
    ("/cases/pending-approvals", READERS),
    ("/cases/assignees", READERS),
    ("/dashboard/summary", READERS),
    ("/reports/summary", READERS),
    ("/system/health", READERS),
    ("/saved-searches", READERS),
    ("/settings", READERS),
    ("/commercial/packages?devices=3", READERS),
    ("/data-sources", OPERATORS),
    ("/ingest/jobs", OPERATORS),
    ("/notification-channels", OPERATORS),
    ("/cloud-connectors", OPERATORS),
    ("/ingest/live/sessions", OPERATORS | {SENSOR}),
    ("/ingest/live/sensors", {ADMIN}),
    ("/ingest/dead-letter", {ADMIN}),
    ("/users", {ADMIN}),
    ("/identity/settings", {ADMIN}),
    ("/audit-sinks", {ADMIN}),
    ("/audit-logs", {ADMIN, AUDITOR}),
    ("/audit-logs/integrity", {ADMIN, AUDITOR}),
    ("/audit-logs/sign-in-security", {ADMIN, AUDITOR}),
)


def _request(org, method, path, role=None, **kwargs):
    headers = org.headers[role] if role else {}
    return org.client.request(method, API + path, headers=headers, **kwargs)


def _expect(response, status, label):
    # Avoid dumping even synthetic token-bearing response bodies into CI logs.
    assert response.status_code == status, (label, response.status_code, status)
    return response.json()


def _audit(org):
    with org.session() as db:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.seq)).all()
        assert all(row.organization_id == org.organization_id for row in rows)
        return [
            (row.seq, row.row_hash, row.action, str(row.actor_id), row.target_id, row.details)
            for row in rows
        ]


def _integrity(org):
    report = _expect(_request(org, "GET", "/audit-logs/integrity", AUDITOR), 200, "chain")
    assert report["ok"] is True and report["broken_at"] == []
    assert report["checked"] == len(_audit(org))


@pytest.fixture
def world(tenant, other_tenant):
    for org in (tenant, other_tenant):
        with org.session() as db:
            # Enforce the acceptance harness, not merely application-level filtering.
            role = db.execute(
                text("SELECT current_user, rolsuper, rolbypassrls FROM pg_roles "
                     "WHERE rolname=current_user")
            ).one()
            assert tuple(role) == ("sentinel_runtime", False, False)
            if db.scalar(select(Role).where(Role.name == SENSOR)) is None:
                db.add(Role(name=SENSOR, description="Synthetic acceptance role"))
                db.commit()
        email = f"qa-sensor-{uuid4().hex}@example.test"
        password = "Qa-only-" + uuid4().hex + "-9!"
        result = _expect(
            _request(org, "POST", "/users", ADMIN, json={
                "email": email, "password": password, "full_name": "Synthetic sensor",
                "roles": [SENSOR],
            }), 201, "sensor account",
        )
        assert result["roles"] == [SENSOR]
        login = _expect(
            _request(org, "POST", "/auth/login", json={
                "email": email, "password": password, "organization_slug": org.slug,
            }), 200, "local fixture sign-in",
        )
        org.headers[SENSOR] = {"Authorization": "Bearer " + login["access_token"]}
    assert tenant.organization_id != other_tenant.organization_id
    return tenant, other_tenant


def test_cr05_read_route_role_matrix(world):
    for org in world:
        before = _audit(org)
        for path, allowed in READ_MATRIX:
            for role in (None, ADMIN, ANALYST, AUDITOR, SENSOR):
                expected = 401 if role is None else 200 if role in allowed else 403
                _expect(_request(org, "GET", path, role), expected, (path, role))
        assert _audit(org) == before
        for role in ALL:
            me = _expect(_request(org, "GET", "/auth/me", role), 200, role)
            assert me["roles"] == [role]
            assert me["organization_id"] == str(org.organization_id)
        _integrity(org)


def test_cr05_identity_settings_and_mutations_are_tenant_scoped(world):
    a, b = world
    mapping_ids = {}
    for org, days in ((a, 32), (b, 67)):
        _expect(_request(org, "PATCH", "/settings", ADMIN, json={"retention_days": days}),
                200, "local settings")
        data = _expect(
            _request(org, "POST", "/identity/mappings", ADMIN,
                     json={"claim_value": "qa-same-group", "role_name": ANALYST}),
            201, "local mapping",
        )
        mapping_ids[org.organization_id] = data["id"]
    assert mapping_ids[a.organization_id] != mapping_ids[b.organization_id]

    for org, other, days in ((a, b, 32), (b, a, 67)):
        own = mapping_ids[org.organization_id]
        foreign = mapping_ids[other.organization_id]
        baseline = (_audit(org), _audit(other))
        for role in (ANALYST, AUDITOR, SENSOR):
            _expect(_request(org, "PATCH", "/settings", role,
                             json={"retention_days": 99}), 403, "role policy")
            _expect(_request(org, "DELETE", f"/identity/mappings/{own}", role),
                    403, "role mapping")
        _expect(_request(org, "DELETE", f"/identity/mappings/{foreign}", ADMIN),
                404, "foreign mapping")
        assert (_audit(org), _audit(other)) == baseline
        assert _expect(_request(org, "GET", "/settings", AUDITOR),
                       200, "tenant settings")["retention_days"] == days
        identity = _expect(_request(org, "GET", "/identity/settings", ADMIN),
                           200, "tenant mappings")
        assert [item["id"] for item in identity["mappings"]] == [own]
        assert foreign not in str(identity)
        me = _expect(_request(org, "GET", "/auth/me", ADMIN), 200, "actor")
        logs = _audit(org)
        policy = [row for row in logs if row[2] == "retention.policy_updated"]
        mapping = [row for row in logs if row[2] == "identity.mapping_added"]
        assert len(policy) == len(mapping) == 1
        assert policy[0][3] == mapping[0][3] == me["id"]
        assert policy[0][5]["days"] == days
        assert mapping[0][4] == own
        assert policy[0][1] and mapping[0][1]
        _integrity(org)


def test_cr05_live_role_change_and_api_key_auth_modes(world):
    a, b = world
    for org, other in ((a, b), (b, a)):
        # A normal admin role update must affect an already-issued user session.
        user = _expect(_request(org, "GET", "/auth/me", ANALYST), 200, "old role")
        path = "/users/" + user["id"]
        assert _request(org, "GET", "/data-sources", ANALYST).status_code == 200
        assert _request(org, "GET", "/audit-logs", ANALYST).status_code == 403
        other_before = _audit(other)
        _expect(_request(org, "PATCH", path, ADMIN, json={"roles": [AUDITOR]}),
                200, "authorized role change")
        me = _expect(_request(org, "GET", "/auth/me", ANALYST), 200, "current role")
        assert me["roles"] == [AUDITOR]
        assert _request(org, "GET", "/data-sources", ANALYST).status_code == 403
        assert _request(org, "GET", "/audit-logs", ANALYST).status_code == 200
        assert _request(org, "GET", "/events", ANALYST).status_code == 200
        assert _audit(other) == other_before

        # The legitimately-issued local tenant-identification key is not a user session.
        issued = _expect(_request(org, "POST", "/api-keys", ADMIN), 200, "fixture key")
        key_id = issued["id"]
        headers = {"Authorization": "ApiKey " + issued["key"]}
        identity = org.client.get(
            f"{API}/api-keys/{org.organization_id}/{key_id}/identity", headers=headers,
        )
        assert _expect(identity, 200, "key scope") == {
            "organization_id": str(org.organization_id), "scope": "tenant:identify",
        }
        for path in ("/auth/me", "/settings", "/identity/settings"):
            response = org.client.get(API + path, headers=headers)
            assert response.status_code == 401, (path, response.status_code)
        revoked = _request(org, "POST", f"/api-keys/{key_id}/revoke", ADMIN)
        _expect(revoked, 200, "fixture key cleanup")
        logs = _audit(org)
        actions = [row for row in logs if row[4] == key_id]
        assert [row[2] for row in actions] == [
            "api_key.issue", "api_key.identify", "api_key.revoke",
        ]
        assert all(row[1] and issued["key"] not in str(row[5]) for row in actions)
        updates = [row for row in logs if row[2] == "user.update" and row[4] == user["id"]]
        assert len(updates) == 1 and updates[0][5]["changed"] == ["roles"]
        assert _audit(other) == other_before
        _integrity(org)
