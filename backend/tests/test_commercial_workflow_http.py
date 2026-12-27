"""Integration coverage using the repository's isolated tenant fixtures."""


def test_saved_search_access_and_replay(tenant, other_tenant):
    client = tenant.client
    actor = tenant.headers["analyst"]
    base = "/api/v1/saved-searches"
    payload = {"name": "Demo", "criteria": {"host": "synthetic", "range": "all"}}
    saved = client.post(base, headers=actor, json=payload)
    assert saved.status_code == 201
    path = f"{base}/{saved.json()['id']}"
    for foreign in (other_tenant.headers["analyst"], tenant.headers["auditor"]):
        assert client.get(base, headers=foreign).json()["total"] == 0
        assert client.post(path + "/run", headers=foreign).status_code == 404
        assert client.delete(path, headers=foreign).status_code == 404
    replay = client.post(path + "/run?page=2&size=1", headers=actor).json()
    assert replay["page"] == 2 and replay["criteria"]["host"] == "synthetic"
    assert client.delete(path, headers=actor).status_code == 200
    shared = client.post(base, headers=actor, json={**payload, "shared": True})
    assert shared.status_code == 201 and shared.json()["owned"]
    path = f"{base}/{shared.json()['id']}"
    peer = tenant.headers["auditor"]
    item = client.get(base, headers=peer).json()["items"][0]
    assert item["shared"] and not item["owned"]
    assert client.post(path + "/run", headers=peer).status_code == 200
    assert client.delete(path, headers=peer).status_code == 404
    outsider = other_tenant.headers["administrator"]
    assert client.get(base, headers=outsider).json()["total"] == 0
    assert client.post(path + "/run", headers=outsider).status_code == 404
    assert client.delete(path, headers=actor).status_code == 200


def test_queue_and_simulated_actions(tenant, other_tenant):
    client = tenant.client
    actor = tenant.headers["analyst"]
    admin = tenant.headers["administrator"]
    base = "/api/v1/cases"
    created = client.post(base, headers=actor, json={"title": "Synthetic case"})
    assert created.status_code == 201
    key = created.json()["id"]
    path = f"{base}/{key}"
    queue = client.get(base + "?unassigned=true", headers=actor).json()
    assert any(row["id"] == key for row in queue["items"])
    foreign = other_tenant.headers["analyst"]
    assert client.get(path + "/timeline", headers=foreign).status_code == 404
    payload = {"action_type": "simulate_host_isolation", "target": "demo",
               "rationale": "Synthetic local test"}
    for operation in ("cancel", "rollback"):
        result = client.post(path + "/responses", headers=actor, json=payload)
        assert result.status_code == 201
        url = path + "/responses/" + result.json()["id"]
        assert client.post(url + "/" + operation, headers=actor).status_code == 403
        if operation == "rollback":
            assert client.post(url + "/approve", headers=admin).status_code == 200
            assert client.post(url + "/simulate", headers=admin).status_code == 200
        assert client.post(url + "/" + operation, headers=admin).status_code == 200
        assert client.post(url + "/" + operation, headers=admin).status_code == 409
    timeline = client.get(path + "/timeline", headers=actor).json()
    phases = {row["phase"] for row in timeline if row["kind"] == "response"}
    assert {"cancelled", "approved", "simulated", "rolled_back"} <= phases

def test_recovery_contract(tenant, other_tenant):
    from uuid import uuid4

    client = tenant.client
    admin = tenant.headers["administrator"]
    base = "/api/v1/recovery-jobs"
    payload = {"operation": "restore", "request_id": str(uuid4())}
    assert client.post(base, headers=admin, json=payload).status_code == 422
    payload["backup_id"] = str(uuid4())
    assert client.post(base, headers=tenant.headers["analyst"], json=payload).status_code == 403
    for _ in range(2):
        result = client.post(base, headers=admin, json=payload)
        assert result.status_code == 202 and result.json()["status"] == "requested"
    path = base + "/" + payload["request_id"]
    assert client.get(path, headers=other_tenant.headers["administrator"]).status_code == 404
    assert client.post(path + "/approve", headers=admin).status_code == 409
    payload["backup_id"] = str(uuid4())
    assert client.post(base, headers=admin, json=payload).status_code == 409
