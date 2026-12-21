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
