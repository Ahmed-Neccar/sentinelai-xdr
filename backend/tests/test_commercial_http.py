def test_v1_compatibility(tenant):
    client = tenant.client
    health = client.get("/api/v1/health")
    assert health.headers["API-Version"] == "1"
    assert health.json()["status"] == "ok"
    assert isinstance(health.json()["service"], str)
    assert client.get("/api/v2/health").status_code == 404
    for response, status in [
        (client.get("/api/v1/users"), 401),
        (client.post("/api/v1/api-keys", headers=tenant.headers["auditor"]), 403),
        (client.post("/api/v1/api-keys?days=0", headers=tenant.headers["administrator"]), 422),
    ]:
        assert response.status_code == status
        assert response.headers["API-Version"] == "1"
        assert set(response.json()["error"]) == {"code", "message", "details"}


def test_key_boundary(tenant, other_tenant):
    client = tenant.client
    admin = tenant.headers["administrator"]
    base = "/api/v1/api-keys"
    created = client.post(base, headers=admin)
    assert created.status_code == 200
    assert created.headers["Cache-Control"] == "no-store"
    key_id = created.json()["id"]
    path = f"{base}/{key_id}"
    identity = f"{base}/{tenant.organization_id}/{key_id}/identity"
    old = {"Authorization": "ApiKey " + created.json()["key"]}
    assert client.get(identity, headers=old).status_code == 200
    assert (
        client.post(path + "/revoke", headers=other_tenant.headers["administrator"]).status_code
        == 403
    )
    rotated = client.post(path + "/rotate", headers=admin)
    new = {"Authorization": "ApiKey " + rotated.json()["key"]}
    assert client.get(identity, headers=old).status_code == 403
    assert client.get(identity, headers=new).status_code == 200
    assert client.post(path + "/revoke", headers=admin).status_code == 200
    assert client.get(identity, headers=new).status_code == 403

    from app.models import AuditLog
    from sqlalchemy import select

    def actions(owner):
        with owner.session() as db:
            rows = db.scalars(
                select(AuditLog)
                .where(AuditLog.target_id == key_id, AuditLog.target_type == "api_key")
                .order_by(AuditLog.seq)
            ).all()
            assert all(row.row_hash for row in rows)
            assert all("key" not in row.details for row in rows)
            return [row.action for row in rows]

    assert actions(tenant) == [
        "api_key.issue",
        "api_key.identify",
        "api_key.rotate",
        "api_key.denied",
        "api_key.identify",
        "api_key.revoke",
        "api_key.denied",
    ]
    assert actions(other_tenant) == ["api_key.denied"]
    for owner in (tenant, other_tenant):
        integrity = owner.client.get(
            "/api/v1/audit-logs/integrity", headers=owner.headers["auditor"]
        )
        assert integrity.status_code == 200 and integrity.json()["ok"]
