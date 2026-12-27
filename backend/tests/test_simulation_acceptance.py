"""Synthetic, in-process acceptance. No sensor or external provider."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from app.api.v1 import cases, ingest
from app.models import AuditLog, ResponseSimulation
from sqlalchemy import select

CENTER = "/api/v1/automation"
SAMPLE = {"sample": "demo-1"}
ADMIN = "administrator"
REVIEW = "reviewer"


@pytest.fixture
def lab(tenant, monkeypatch):
    from test_response_workflow_api import _login, _role, _user

    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected dispatch")

    monkeypatch.setattr(cases, "notify_block_event", forbidden)
    monkeypatch.setattr(ingest, "_pending_response_actions", forbidden)
    monkeypatch.setattr(cases, "_enforcing_sensors", lambda db: [])
    email = f"review-{uuid4().hex}@example.test"
    with tenant.session() as db:
        _user(db, tenant.organization_id, email, _role(db, ADMIN))
        db.commit()
    tenant.headers[REVIEW] = _login(tenant.client, tenant.slug, email)
    return tenant


def post(t, path, role=REVIEW, body=None, expected=200, code=None):
    r = t.client.post(path, headers=t.headers[role] if role else {}, json=body)
    assert r.status_code == expected, (path, r.status_code, expected)
    if code:
        assert r.json()["error"]["code"] == code
    return r.json()


def race(call):
    gate = Barrier(2, timeout=15)

    def submit():
        gate.wait()
        return call()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(submit) for _ in range(2)]
        return [f.result(timeout=30) for f in futures]


def proposal(t):
    created = post(t, "/api/v1/cases", ADMIN, {"title": "Synthetic review"}, 201)
    return f"/api/v1/cases/{created['id']}/responses", {
        "action_type": "simulate_host_isolation",
        "target": "lab-host.example.test",
        "rationale": "Audit-only synthetic test",
        "idempotency_key": uuid4().hex,
    }


def audit(t, key, expected, final):
    with t.session() as db:
        row = db.get(ResponseSimulation, UUID(key))
        assert row.status == final
        assert row.sensor_id is None and row.enforcement_status is None
        entries = db.scalars(
            select(AuditLog).where(AuditLog.target_id == key).order_by(AuditLog.seq)
        ).all()
        assert [e.action for e in entries] == [f"response.simulation.{s}" for s in expected]
        assert all(e.details["case_id"] == str(row.case_id) for e in entries)
        assert entries[0].actor_id == row.requested_by
        if final == "rolled_back":
            assert row.requested_by != row.approved_by == row.simulated_by
            assert all(e.actor_id == row.approved_by for e in entries[1:])
            assert entries[-1].details["previous_status"] == "simulated"
            assert all(e.details["execution"] == "none; audit record only" for e in entries[-2:])


def test_response_races_and_compensation(lab, other_tenant):
    url, payload = proposal(lab)
    post(lab, url, None, payload, 401)
    post(lab, url, "auditor", payload, 403)
    first, replay = race(lambda: post(lab, url, ADMIN, payload, 201))
    assert first == replay and first["status"] == "proposed"
    key = first["id"]
    path = f"{url}/{key}"
    post(lab, url, ADMIN, dict(payload, target="other.example.test"), 409, "idempotency_conflict")
    for verb in ("approve", "reject"):
        post(lab, f"{path}/{verb}", ADMIN, expected=403, code="separation_of_duties")
    for verb in ("approve", "simulate", "rollback"):
        post(lab, f"{path}/{verb}", "analyst", expected=403)
        post(other_tenant, f"{path}/{verb}", ADMIN, expected=404)
    post(lab, path + "/simulate", expected=409, code="invalid_transition")
    post(lab, path + "/rollback", expected=409, code="invalid_transition")
    for verb, state in (
        ("approve", "approved"), ("simulate", "simulated"), ("rollback", "rolled_back")
    ):
        endpoint = f"{path}/{verb}"
        pair = race(
            lambda endpoint=endpoint: lab.client.post(endpoint, headers=lab.headers[REVIEW])
        )
        winner, conflict = sorted(pair, key=lambda r: r.status_code)
        assert (winner.status_code, conflict.status_code) == (200, 409)
        assert winner.json()["status"] == state
        assert conflict.json()["error"]["code"] == "invalid_transition"
        post(lab, endpoint, expected=409, code="invalid_transition")
    assert post(lab, url, ADMIN, payload, 201)["status"] == "rolled_back"
    post(lab, path + "/simulate", expected=409)
    audit(lab, key, ["proposed", "approved", "recorded", "rolled_back"], "rolled_back")
    timeline = lab.client.get(url.removesuffix("/responses") + "/timeline",
                              headers=lab.headers["auditor"])
    assert timeline.status_code == 200
    phases = [e["phase"] for e in timeline.json() if e.get("response_id") == key]
    assert phases == ["created", "approved", "simulated", "rolled_back"]


def test_response_terminal_states(lab):
    for terminal in ("cancelled", "rejected", "expired"):
        url, payload = proposal(lab)
        key = post(lab, url, ADMIN, payload, 201)["id"]
        path = f"{url}/{key}"
        if terminal == "expired":
            with lab.session() as db:
                db.get(ResponseSimulation, UUID(key)).expires_at = datetime.now(UTC) - timedelta(
                    minutes=1
                )
                db.commit()
            post(lab, path + "/approve", expected=409, code="proposal_expired")
        else:
            verb = "cancel" if terminal == "cancelled" else "reject"
            assert post(lab, f"{path}/{verb}")["status"] == terminal
        for verb in ("approve", "simulate", "rollback"):
            post(lab, f"{path}/{verb}", expected=409, code="invalid_transition")
        audit(lab, key, ["proposed", terminal], terminal)


def plan(base, action, seconds=1):
    return dict(
        book="triage", base=base, trigger="alert", scope="lab-a", minimum=70, ttl_minutes=1,
        steps=[dict(action="local_case", seconds=1), dict(action=action, seconds=seconds)],
    )


def history(t):
    r = t.client.get(CENTER, headers=t.headers["auditor"])
    assert r.status_code == 200 and r.json()["simulation_only"] is True
    return r.json()["versions"]


def test_offline_replay_and_rollback(lab, other_tenant):
    draft = plan(0, "simulate_host_isolation")
    post(lab, CENTER, "auditor", draft, 403)
    assert post(lab, CENTER, ADMIN, draft)["version"] == 1
    post(lab, CENTER, ADMIN, draft, 409, "stale")
    path = CENTER + "/triage/1"
    run = path + "/simulate"
    undo = path + "/rollback"
    post(lab, path + "/approve", ADMIN, expected=403, code="independent")
    post(lab, path + "/approve", "analyst", expected=403)
    post(lab, run, ADMIN, SAMPLE, 409, "pending")
    post(lab, path + "/approve")
    post(lab, path + "/approve", expected=409, code="approved")
    first, again = race(lambda: post(lab, run, "analyst", SAMPLE))
    assert first == again and first["status"] == "simulated"
    assert first["artifacts"][0]["state"] == "open"
    post(lab, undo, "analyst", SAMPLE, 403, "owner")
    assert post(lab, path + "/revoke")["status"] == "revoked"
    post(lab, run, ADMIN, SAMPLE, 409, "revoked")
    result, replay = race(lambda: post(lab, undo, REVIEW, SAMPLE))
    assert result == replay and result["status"] == "rolled_back"
    assert result["undo"] == ["simulate_host_isolation", "local_case"]
    assert result["artifacts"][0]["state"] == "void"
    row = history(lab)[0]
    assert row["author"] != row["approved_by"]
    assert [e["action"] for e in row["audit"]] == [
        "proposed", "approved", "simulated", "revoked", "rolled_back",
    ]
    assert row["runs"]["demo-1"] == result
    assert history(other_tenant) == []


def test_offline_unsuccessful_runs(lab):
    for base, action, seconds, state in (
        (0, "simulate_failure", 1, "failed"),
        (1, "simulate_host_isolation", 120, "timeout"),
        (2, "simulate_host_isolation", 1, "skipped"),
    ):
        post(lab, CENTER, ADMIN, plan(base, action, seconds))
        path = f"{CENTER}/triage/{base + 1}"
        post(lab, path + "/approve")
        sample = {"sample": "demo-3"} if state == "skipped" else SAMPLE
        result = post(lab, path + "/simulate", REVIEW, sample)
        assert result["status"] == state and not result.get("artifacts")
        assert post(lab, path + "/simulate", REVIEW, sample) == result
        if state != "skipped":
            assert result["failure"]["status"] == state
            assert result["undo"] == ["local_case"]
        post(lab, path + "/rollback", REVIEW, sample, 409, "invalid_run")
        assert [e["action"] for e in history(lab)[-1]["audit"]] == ["proposed", "approved", state]
