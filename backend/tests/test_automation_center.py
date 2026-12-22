from datetime import UTC, datetime
from uuid import uuid4

from app.api.deps import get_current_user
from app.automation import history
from app.core.contract import API_PREFIX
from app.main import app
from app.schemas.common import TokenUser
from fastapi.testclient import TestClient


def test_center():
    actor = TokenUser(
        id=uuid4(),
        organization_id=uuid4(),
        roles=["analyst"],
        email="",
        full_name="",
        is_active=True,
    )
    app.dependency_overrides[get_current_user] = lambda: actor
    try:
        exercise(TestClient(app), actor)
    finally:
        app.dependency_overrides.pop(get_current_user)
        history.pop(actor.organization_id, None)


def exercise(client, actor):
    url = API_PREFIX + "/automation"
    path = url + "/triage/1/"
    plan = dict(
        book="triage",
        base=0,
        trigger="alert",
        scope="lab-a",
        minimum=90,
        ttl_minutes=5,
        steps=[
            dict(action="simulate_host_isolation", seconds=4),
            dict(action="simulate_account_disable", seconds=3),
        ],
    )

    def run(sample="demo-1"):
        return client.post(path + "simulate", json={"sample": sample})

    for invalid in [
        dict(target="demo"),
        dict(steps=[]),
        dict(ttl_minutes=0),
        dict(steps=[dict(action="live", seconds=1)]),
    ]:
        assert client.post(url, json=plan | invalid).status_code == 422
        assert client.post(url + "/preview", json=plan | invalid).status_code == 422
    preview = client.post(url + "/preview", json=plan).json()
    assert client.get(url).json()["versions"] == []
    assert client.post(url, json=plan).json() == {"version": 1}
    assert client.post(url, json=plan).status_code == 409
    assert run().status_code == 409
    assert client.post(path + "revoke").status_code == 403
    assert client.post(path + "approve").status_code == 403
    actor.roles = ["administrator"]
    assert client.post(path + "approve").status_code == 403
    actor.id = uuid4()
    org = actor.organization_id
    assert client.post(path + "revoke").status_code == 409
    actor.organization_id = uuid4()
    assert client.get(url).json()["versions"] == []
    assert client.post(path + "approve").status_code == 409
    actor.organization_id = org
    assert client.post(path + "approve").status_code == 200
    actor.roles = ["auditor"]
    assert client.post(url + "/preview", json=plan).status_code == 403
    assert run().status_code == client.post(url, json=plan).status_code == 403
    actor.roles = ["analyst"]
    assert run("unknown").status_code == 422
    result = run().json()
    assert result == run().json() == preview["demo-1"]
    assert preview["demo-2"] == run("demo-2").json()
    assert result["duration_seconds"] == 7
    assert [s["offset_seconds"] for s in result["timeline"]] == [0, 4]
    for sample in ("demo-2", "demo-3"):
        assert run(sample).json()["timeline"] == []
    assert run("demo-2").json()["reasons"] == ["trigger", "scope", "minimum"]
    assert run("demo-3").json()["reasons"] == ["minimum"]
    audit = client.get(url).json()["versions"][0]["audit"]
    assert [a["action"] for a in audit] == [
        "proposed",
        "approved",
        "simulated",
        "skipped",
        "skipped",
    ]
    assert client.post(path + "revoke").status_code == 403
    actor.roles = ["administrator"]
    actor.id = uuid4()
    assert client.post(path + "revoke").json() == {"status": "revoked"}
    for endpoint in ("approve", "revoke"):
        assert client.post(path + endpoint).status_code == 409
    assert run().status_code == 409
    row = client.get(url).json()["versions"][0]
    assert row["runs"]["demo-1"] == result
    assert row["revoked_by"] == row["audit"][-1]["actor"] == str(actor.id)
    assert row["audit"][-1]["action"] == "revoked"
    assert client.post(url, json=plan | {"base": 1}).json()["version"] == 2
    assert run().status_code == 409
    history[org][-1]["expires"] = datetime.now(UTC)
    actor.roles = ["administrator"]
    actor.id = uuid4()
    assert client.post(url + "/triage/2/approve").status_code == 409


def test_model_recommendations(monkeypatch):
    actor = TokenUser(
        id=uuid4(),
        organization_id=uuid4(),
        roles=["analyst"],
        email="",
        full_name="",
        is_active=True,
    )
    monkeypatch.setitem(app.dependency_overrides, get_current_user, lambda: actor)
    monkeypatch.setitem(history, actor.organization_id, [])
    client = TestClient(app)
    url = API_PREFIX + "/automation"
    event = {"sample": "demo-1"}
    plan = dict(
        source="ai",
        book="triage",
        trigger="alert",
        scope="lab-a",
        minimum=1,
        ttl_minutes=1,
        base=0,
        steps=[dict(action=a, seconds=2) for a in ("local_case", "notification_draft")],
    )
    for extra in (
        dict(source="system"),
        dict(approved_by="model"),
        dict(requires_approval=False),
        dict(steps=[dict(action="local_case", seconds=True)]),
        dict(steps=[dict(action="notification_draft", seconds=1, recipient="external")]),
    ):
        assert client.post(url, json=plan | extra).status_code == 422

    def call(action):
        return client.post(f"{url}/triage/{version}/{action}", json=event)

    version = 1
    assert client.post(url, json=plan).is_success
    result = call("simulate").json()
    assert result == call("simulate").json()
    assert [a["state"] for a in result["artifacts"]] == ["open", "unsent"]
    undo = call("rollback").json()
    assert undo == call("rollback").json() == call("simulate").json()
    assert undo["undo"] == ["notification_draft", "local_case"]
    assert all(a["state"] == "void" for a in undo["artifacts"])
    assert len(history[actor.organization_id][0]["audit"]) == 3
    author = actor.id
    for version, action, seconds, expected in [
        (2, "simulate_host_isolation", 1, "cancelled"),
        (3, "simulate_failure", 1, "failed"),
        (4, "simulate_account_disable", 60, "timeout"),
        (5, "simulate_source_ip_block", 1, "simulated"),
    ]:
        actor.id, actor.roles = author, ["analyst"]
        steps = plan["steps"] + [dict(action=action, seconds=seconds)]
        assert client.post(
            url, json=plan | dict(base=version - 1, source="ml", steps=steps)
        ).is_success
        assert call("simulate").status_code == 409
        actor.id = uuid4()
        assert call("cancel").status_code == 403
        actor.roles = ["administrator"]
        if expected == "cancelled":
            assert call("cancel").json() == call("cancel").json() == {"status": expected}
            assert call("approve").status_code == call("simulate").status_code == 409
            continue
        assert call("approve").is_success
        run = call("simulate").json()
        assert run == call("simulate").json()
        assert run["status"] == expected
        if expected != "simulated":
            assert "artifacts" not in run and run["undo"] == undo["undo"]
            assert call("rollback").status_code == 409
    assert call("revoke").is_success
    actor.roles = ["analyst"]
    assert call("rollback").status_code == 403
    actor.roles = ["administrator"]
    assert call("rollback").json()["status"] == "rolled_back"


def test_product_boundary(monkeypatch):
    actor = TokenUser(
        id=uuid4(),
        organization_id=uuid4(),
        roles=["administrator"],
        email="",
        full_name="",
        is_active=True,
    )
    monkeypatch.setitem(app.dependency_overrides, get_current_user, lambda: actor)
    client = TestClient(app)
    url = API_PREFIX + "/automation"
    path = url + "/containment/1/"
    event = {"sample": "demo-1"}
    actions = ["simulate_host_isolation", "simulate_account_disable", "simulate_source_ip_block"]
    products = ["Lab EDR", "Lab IAM", "Lab Firewall"]
    tenants = [uuid4(), uuid4(), uuid4(), uuid4(), uuid4()]
    for fault, tenant in enumerate(tenants):
        actor.organization_id = tenant
        monkeypatch.setitem(history, tenant, [])
        state = client.get(url).json()
        assert state["versions"] == [] and state["simulation_only"]
        assert [state["products"][a] for a in actions] == products
        for op in ("simulate", "rollback"):
            assert client.post(path + op, json=event).status_code == 409
        steps = [dict(action=a, seconds=2, unavailable=i == fault) for i, a in enumerate(actions)]
        if fault == 3:
            steps[2]["seconds"] = 61
        plan = dict(
            book="containment",
            base=0,
            trigger="alert",
            scope="lab-a",
            minimum=70,
            ttl_minutes=1,
            steps=steps,
        )
        for extra in (
            dict(product="external"),
            dict(organization_id=str(tenants[0])),
            dict(unavailable="true"),
        ):
            bad = plan | dict(steps=[steps[0] | extra])
            assert client.post(url, json=bad).status_code == 422
        preview = client.post(url + "/preview", json=plan).json()["demo-1"]
        assert client.post(url, json=plan).is_success
        actor.id = uuid4()
        assert client.post(path + "approve").is_success
        run = client.post(path + "simulate", json=event).json()
        assert run == preview == client.post(path + "simulate", json=event).json()
        audit = client.get(url).json()["versions"][0]["audit"]
        assert len(audit) == 3 and audit[-1]["actor"] == str(actor.id)
        assert [a["product"] for a in audit[-1]["attempts"]] == products[: fault + 1]
        if fault < 4:
            index = min(fault, 2)
            assert run["status"] == ("timeout" if fault == 3 else "failed")
            assert run["failure"] == audit[-1]["attempts"][-1]
            assert run["undo"] == actions[:index][::-1]
            assert client.post(path + "rollback", json=event).status_code == 409
        else:
            assert run["status"] == "simulated"
            assert client.post(path + "rollback", json=event).json()["undo"] == actions[::-1]
            audit = client.get(url).json()["versions"][0]["audit"]
            assert [a["action"] for a in audit[-1]["attempts"]] == ["unblock", "enable", "release"]
    actor.organization_id = tenants[0]
    assert client.post(path + "simulate", json=event).json()["failure"]["product"] == products[0]
