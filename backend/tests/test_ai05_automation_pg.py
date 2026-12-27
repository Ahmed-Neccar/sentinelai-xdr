"""AI-05 independent synthetic automation acceptance; no real execution."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from app.api.v1 import cases, ingest
from app.core.security import hash_password
from app.main import app
from app.models import (
    AuditLog,
    Case,
    NotificationDelivery,
    ResponseSimulation,
    Role,
    SensorRegistration,
    User,
    UserRole,
)
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

CENTER = "/api/v1/automation"
ADMIN = "administrator"
SECOND = "ai05-reviewer"
EVENT = {"sample": "demo-1"}


@pytest.fixture
def pair(tenant, other_tenant, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected real-action or notification dispatch path")

    # _enforcing_sensors is a read-only listing used by case timeline; empty DB is checked.
    monkeypatch.setattr(cases, "notify_block_event", forbidden)
    monkeypatch.setattr(ingest, "_pending_response_actions", forbidden)
    for t in (tenant, other_tenant):
        password = "Synthetic-" + uuid4().hex + "!"
        email = f"ai05-{uuid4().hex}@example.test"
        with t.session() as db:
            runtime = db.execute(text(
                "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles "
                "WHERE rolname = current_user"
            )).one()
            assert tuple(runtime) == ("sentinel_runtime", False, False)
            role = db.scalar(select(Role).where(Role.name == ADMIN))
            primary = db.scalar(select(User).where(User.email == t.emails[ADMIN]))
            user = User(
                organization_id=t.organization_id, email=email, full_name="AI05 independent",
                hashed_password=hash_password(password),
            )
            db.add(user)
            db.flush()
            db.add(UserRole(
                organization_id=t.organization_id, user_id=user.id, role_id=role.id,
            ))
            actors = {ADMIN: str(primary.id), SECOND: str(user.id)}
            assert actors[ADMIN] != actors[SECOND]
            db.commit()
        response = t.client.post("/api/v1/auth/login", json={
            "organization_slug": t.slug, "email": email, "password": password,
        })
        assert response.status_code == 200
        t.headers[SECOND] = {"Authorization": "Bearer " + response.json()["access_token"]}
        t.ai05_actors = actors
    assert tenant.organization_id != other_tenant.organization_id
    return tenant, other_tenant


def post(t, url, role=SECOND, body=None, expected=200, code=None):
    result = t.client.post(url, headers=t.headers[role] if role else {}, json=body)
    assert result.status_code == expected, (url, result.status_code, result.text)
    data = result.json()
    if code:
        assert data["error"]["code"] == code, data
    return data


def parallel(requests):
    """Separate HTTP clients, simultaneous starts, real DB transactions/lock."""
    barrier = Barrier(len(requests), timeout=20)

    def send(item):
        t, url, role, payload = item
        # Pair fixture already ran lifespan; avoid startup races unrelated to the test.
        client = TestClient(app)
        try:
            barrier.wait()
            result = client.post(url, headers=t.headers[role], json=payload)
            return result.status_code, result.json()
        finally:
            client.close()

    with ThreadPoolExecutor(max_workers=len(requests)) as pool:
        jobs = [pool.submit(send, item) for item in requests]
        return [job.result(timeout=45) for job in jobs]


def race(t, url, role=SECOND, body=None, n=3):
    return parallel([(t, url, role, body)] * n)


def one_transition(t, url, status):
    entries = race(t, url)
    assert sorted(code for code, _ in entries) == [200, 409, 409]
    for code, data in entries:
        if code == 200:
            assert data["status"] == status
        else:
            assert data["error"]["code"] == "invalid_transition"


def create_case(t, label):
    return post(t, "/api/v1/cases", ADMIN, {"title": label}, 201)["id"]


def proposal(key, target="synthetic-account"):
    return {
        "action_type": "simulate_account_disable", "target": target,
        "rationale": "Independent synthetic review only", "idempotency_key": key,
    }


def assert_no_real_effects(t, cases_count, responses_count):
    with t.session() as db:
        for model, count in (
            (Case, cases_count), (ResponseSimulation, responses_count),
            (SensorRegistration, 0), (NotificationDelivery, 0),
        ):
            assert db.scalar(select(func.count()).select_from(model)) == count
        for row in db.scalars(select(ResponseSimulation)).all():
            assert row.action_type.startswith("simulate_")
            assert all(getattr(row, key) is None for key in (
                "sensor_id", "duration_minutes", "enforcement_status", "dispatched_at",
                "enforced_at", "removed_at", "block_until",
            ))


def assert_audit(t, response_id, actions, actors, state):
    with t.session() as db:
        row = db.get(ResponseSimulation, UUID(response_id))
        assert row.status == state
        entries = db.scalars(select(AuditLog).where(
            AuditLog.target_id == response_id,
        ).order_by(AuditLog.seq)).all()
        assert [entry.action for entry in entries] == [
            "response.simulation." + action for action in actions
        ]
        assert [str(entry.actor_id) for entry in entries] == actors
        assert all(entry.details["case_id"] == str(row.case_id) for entry in entries)
        assert all(a.seq < b.seq for a, b in zip(entries, entries[1:], strict=False))
        if state == "rolled_back":
            assert row.approved_by != row.requested_by
            assert row.simulated_by == row.approved_by
            assert entries[-1].details["previous_status"] == "simulated"
            assert all(entry.details["execution"] == "none; audit record only"
                       for entry in entries[-2:])


def test_ai05_response_pg_isolation_and_races(pair):
    a, b = pair
    same_key = "ai05-" + uuid4().hex
    urls = [f"/api/v1/cases/{create_case(t, 'AI05 durable response')}/responses"
            for t in pair]
    ids = []
    body = proposal(same_key)
    for t, url in zip(pair, urls, strict=True):
        post(t, url, None, body, 401, "unauthenticated")
        post(t, url, "auditor", body, 403, "forbidden")
        entries = race(t, url, ADMIN, body)
        assert all(code == 201 for code, _ in entries)
        assert all(result == entries[0][1] for _, result in entries)
        result = entries[0][1]
        assert result["status"] == "proposed"
        assert result["execution"] == "none; audit record only"
        ids.append(result["id"])
        # Same idempotency key, altered target/rationale/action never mutates original.
        for change in (
            {"target": "different-synthetic"}, {"rationale": "Different synthetic reason"},
            {"action_type": "simulate_host_isolation"},
        ):
            post(t, url, ADMIN, {**body, **change}, 409, "idempotency_conflict")
        assert post(t, url, ADMIN, body, 201) == result
    assert ids[0] != ids[1]
    for t, other, url, response_id, foreign_id in (
        (a, b, urls[0], ids[0], ids[1]), (b, a, urls[1], ids[1], ids[0]),
    ):
        path = f"{url}/{response_id}"
        for verb in ("approve", "reject"):
            post(t, f"{path}/{verb}", ADMIN, expected=403, code="separation_of_duties")
        for verb in ("approve", "simulate", "rollback"):
            for role in ("analyst", "auditor"):
                post(t, f"{path}/{verb}", role, expected=403, code="forbidden")
            post(other, f"{path}/{verb}", ADMIN, expected=404, code="not_found")
        post(t, path + "/simulate", expected=409, code="invalid_transition")
        post(t, path + "/rollback", expected=409, code="invalid_transition")
        for verb, state in (
            ("approve", "approved"), ("simulate", "simulated"), ("rollback", "rolled_back"),
        ):
            one_transition(t, f"{path}/{verb}", state)
            post(t, f"{path}/{verb}", expected=409, code="invalid_transition")
        final = post(t, url, ADMIN, body, 201)
        assert final["id"] == response_id and final["status"] == "rolled_back"
        actors = t.ai05_actors
        assert_audit(t, response_id, ["proposed", "approved", "recorded", "rolled_back"],
                     [actors[ADMIN], *([actors[SECOND]] * 3)], "rolled_back")
        timeline = t.client.get(url.removesuffix("/responses") + "/timeline",
                                headers=t.headers["auditor"])
        assert timeline.status_code == 200
        assert [e["phase"] for e in timeline.json() if e.get("response_id") == response_id] == [
            "created", "approved", "simulated", "rolled_back",
        ]
        with t.session() as db:
            assert db.get(ResponseSimulation, UUID(foreign_id)) is None
            assert db.scalar(select(func.count()).select_from(AuditLog).where(
                AuditLog.target_id == foreign_id,
            )) == 0
        assert_no_real_effects(t, 1, 1)


def test_ai05_cross_case_idempotency_collision(pair):
    for t in pair:
        first = f"/api/v1/cases/{create_case(t, 'AI05 collision one')}/responses"
        second = f"/api/v1/cases/{create_case(t, 'AI05 collision two')}/responses"
        body = proposal("ai05-" + uuid4().hex)
        entries = parallel([(t, first, ADMIN, body), (t, second, SECOND, body)])
        assert sorted(code for code, _ in entries) == [201, 409]
        for code, data in entries:
            if code == 201:
                winner = data
            else:
                assert data["error"]["code"] == "idempotency_conflict"
        path = first if winner["case_id"] == first.split("/")[-2] else second
        loser = second if path == first else first
        post(t, loser, ADMIN, body, 409, "idempotency_conflict")
        assert post(t, path, ADMIN, body, 201) == winner
        assert_audit(t, winner["id"], ["proposed"], [winner["requested_by"]], "proposed")
        assert_no_real_effects(t, 2, 1)


def history(t):
    result = t.client.get(CENTER, headers=t.headers["auditor"])
    assert result.status_code == 200 and result.json()["simulation_only"] is True
    return result.json()["versions"]


def plan(base=0, actions=(), book="containment", minimum=80, ttl=10):
    return {
        "source": "manual", "book": book, "base": base, "trigger": "alert",
        "scope": "lab-a", "minimum": minimum, "ttl_minutes": ttl,
        "steps": [{"action": action, "seconds": seconds} for action, seconds in actions],
    }


def test_ai05_offline_dual_tenant_and_compensation(pair):
    a, b = pair
    actions = [
        ("notification_draft", 2), ("local_case", 3),
        ("simulate_account_disable", 4), ("simulate_source_ip_block", 5),
    ]
    path = CENTER + "/containment/1"
    assert history(a) == history(b) == []
    draft = plan(actions=actions)
    post(a, CENTER, None, draft, 401, "unauthenticated")
    post(a, CENTER, "auditor", draft, 403, "forbidden")
    preview = post(a, CENTER + "/preview", ADMIN, draft)
    assert preview["demo-1"]["status"] == "simulated" and history(a) == []
    entries = race(a, CENTER, ADMIN, draft)
    assert sorted(code for code, _ in entries) == [200, 409, 409]
    assert [data for code, data in entries if code == 200] == [{"version": 1}]
    assert all(data["error"]["code"] == "stale" for code, data in entries if code == 409)
    post(a, path + "/approve", ADMIN, expected=403, code="independent")
    post(a, path + "/approve", "analyst", expected=403, code="forbidden")
    post(a, path + "/simulate", ADMIN, EVENT, 409, "pending")
    post(b, path + "/approve", expected=409, code="stale")
    post(b, path + "/simulate", SECOND, EVENT, 409, "stale")
    post(b, path + "/rollback", SECOND, EVENT, 409, "invalid_run")
    assert history(b) == []
    approvals = race(a, path + "/approve")
    assert sorted(code for code, _ in approvals) == [200, 409, 409]
    assert all(data["error"]["code"] == "approved"
               for code, data in approvals if code == 409)
    for sample, reasons in (("demo-2", ["trigger", "scope", "minimum"]),
                            ("demo-3", ["minimum"])):
        skipped = post(a, path + "/simulate", "analyst", {"sample": sample})
        assert skipped == {
            "status": "skipped", "timeline": [], "duration_seconds": 0, "reasons": reasons,
        }
    entries = race(a, path + "/simulate", "analyst", EVENT)
    assert all(code == 200 and data == entries[0][1] for code, data in entries)
    result = entries[0][1]
    assert result["status"] == "simulated" and result["duration_seconds"] == 14
    assert [step["offset_seconds"] for step in result["timeline"]] == [0, 2, 5, 9]
    assert [step["product"] for step in result["timeline"]] == [
        "Local", "Local", "Lab IAM", "Lab Firewall",
    ]
    assert [artifact["state"] for artifact in result["artifacts"]] == ["unsent", "open"]
    assert post(a, path + "/simulate", ADMIN, EVENT) == result
    post(a, path + "/rollback", "analyst", EVENT, 403, "owner")
    # Tenant B uses same book/version/sample, different plan, distinct history.
    assert post(b, CENTER, ADMIN, plan(actions=[
        ("local_case", 1), ("simulate_host_isolation", 1),
    ])) == {"version": 1}
    post(b, path + "/approve", SECOND)
    b_run = post(b, path + "/simulate", SECOND, EVENT)
    assert b_run["status"] == "simulated" and b_run != result
    assert post(a, path + "/revoke") == {"status": "revoked"}
    post(a, path + "/simulate", ADMIN, EVENT, 409, "revoked")
    entries = race(a, path + "/rollback", SECOND, EVENT)
    assert all(code == 200 and data == entries[0][1] for code, data in entries)
    rolled = entries[0][1]
    assert rolled["status"] == "rolled_back"
    assert rolled["undo"] == [action for action, _ in reversed(actions)]
    assert [art["state"] for art in rolled["artifacts"]] == ["void", "void"]
    assert [art["id"] for art in rolled["artifacts"]] == [
        art["id"] for art in result["artifacts"]
    ]
    first, second = history(a)[0], history(b)[0]
    assert [entry["action"] for entry in first["audit"]] == [
        "proposed", "approved", "skipped", "skipped", "simulated", "revoked", "rolled_back",
    ]
    assert first["author"] == a.ai05_actors[ADMIN]
    assert first["approved_by"] == a.ai05_actors[SECOND]
    assert first["audit"][-1]["actor"] == a.ai05_actors[SECOND]
    assert first["runs"]["demo-1"] == rolled
    assert [entry["action"] for entry in first["audit"][-1]["attempts"]] == [
        "unblock", "enable", "void", "void",
    ]
    assert all(entry["status"] == "rolled_back" for entry in first["audit"][-1]["attempts"])
    assert second["runs"]["demo-1"] == b_run
    assert [entry["action"] for entry in second["audit"]] == [
        "proposed", "approved", "simulated",
    ]
    for t in pair:
        assert_no_real_effects(t, 0, 0)


def test_ai05_offline_failure_timeout_skip(pair):
    for t in pair:
        for base, action, duration, expected in (
            (0, "simulate_failure", 1, "failed"),
            (1, "simulate_host_isolation", 120, "timeout"),
            (2, "simulate_account_disable", 1, "skipped"),
        ):
            draft = plan(base, [("notification_draft", 2), ("local_case", 3),
                                (action, duration)], book="triage", ttl=1)
            assert post(t, CENTER, ADMIN, draft) == {"version": base+1}
            path = f"{CENTER}/triage/{base+1}"
            post(t, path + "/approve", SECOND)
            sample = {"sample": "demo-3"} if expected == "skipped" else EVENT
            run = post(t, path + "/simulate", SECOND, sample)
            assert run["status"] == expected and "artifacts" not in run
            assert post(t, path + "/simulate", "analyst", sample) == run
            post(t, path + "/rollback", SECOND, sample, 409, "invalid_run")
            row = history(t)[-1]
            assert [entry["action"] for entry in row["audit"]] == [
                "proposed", "approved", expected,
            ]
            if expected == "skipped":
                assert run["timeline"] == [] and run["reasons"] == ["minimum"]
                assert row["audit"][-1]["attempts"] == [] and "failure" not in run
            else:
                assert run["duration_seconds"] == 5 and len(run["timeline"]) == 2
                assert run["undo"] == ["local_case", "notification_draft"]
                assert run["failure"]["status"] == expected
                assert run["failure"]["action"] == action
                assert [step["status"] for step in row["audit"][-1]["attempts"]] == [
                    "simulated", "simulated", expected,
                ]
        # Deterministic preview TTL boundary; no history mutation or actual wait.
        for seconds, expected in ((60, "simulated"), (61, "timeout")):
            draft = plan(3, [("local_case", seconds)], book="triage", ttl=1)
            assert post(t, CENTER + "/preview", ADMIN, draft)["demo-1"]["status"] == expected
        assert len(history(t)) == 3
        assert_no_real_effects(t, 0, 0)
