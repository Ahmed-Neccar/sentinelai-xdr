"""Characterize the offline lab boundary. Passing does not certify durable history."""

import multiprocessing
import os
from contextlib import contextmanager
from functools import partial
from uuid import UUID


def identity(actor):
    return actor


def serve(pipe):
    from app.api.deps import get_current_user
    from app.automation import router
    from app.core.errors import http_exception_handler
    from app.schemas.common import TokenUser
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from starlette.exceptions import HTTPException

    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    app.add_exception_handler(HTTPException, http_exception_handler)
    with TestClient(app) as client:
        while True:
            msg = pipe.recv()
            if msg is None:
                return
            org, path, payload = msg
            actor = TokenUser(
                id=UUID(int=100 + org), organization_id=UUID(int=org), roles=["administrator"],
                email="fixture@example.test", full_name="Lab", is_active=True,
            )

            app.dependency_overrides[get_current_user] = partial(identity, actor)
            url = "/api/v1/automation" + path
            response = client.get(url) if payload is None else client.post(url, json=payload)
            pipe.send((os.getpid(), response.status_code, response.json()))


@contextmanager
def worker():
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe()
    process = ctx.Process(target=serve, args=(child,))
    process.start()
    child.close()

    def call(org, path="", payload=None, expected=200):
        parent.send((org, path, payload))
        assert parent.poll(30), "Offline API timed out"
        pid, code, data = parent.recv()
        assert pid == process.pid and code == expected, (pid, code, data)
        action = path or ("history" if payload is None else "propose")
        state = data.get("status") or data.get("error", {}).get("code")
        detail = data.get("version", len(data.get("versions", [])))
        print("offline", pid, org, action, code, state or detail)
        return data

    try:
        yield process.pid, call
    finally:
        if process.is_alive():
            parent.send(None)
        parent.close()
        process.join(10)
        if process.is_alive():
            process.terminate()
            process.join(10)
        assert process.exitcode == 0


RUN = "/triage/1/simulate"
UNDO = "/triage/1/rollback"
EVENT = {"sample": "demo-1"}
PLAN = {
    "book": "triage", "base": 0, "trigger": "alert", "scope": "lab-a",
    "minimum": 50, "ttl_minutes": 60, "steps": [{"action": "local_case", "seconds": 1}],
}


def empty(call, org):
    state = call(org)
    assert state["simulation_only"] and state["versions"] == []
    assert call(org, RUN, EVENT, 409)["error"]["code"] == "stale"
    assert call(org, UNDO, EVENT, 409)["error"]["code"] == "invalid_run"
    assert call(org)["versions"] == []


def start(call, org, unavailable=False):
    step = dict(PLAN["steps"][0], unavailable=unavailable)
    draft = dict(PLAN, steps=[step])
    assert call(org, "", draft) == {"version": 1}
    assert call(org, "", draft, 409)["error"]["code"] == "stale"
    result = call(org, RUN, EVENT)
    assert call(org, RUN, EVENT) == result
    return result


def check(call, org, actions):
    versions = call(org)["versions"]
    assert len(versions) == 1
    row = versions[0]
    assert [item["action"] for item in row["audit"]] == actions
    assert {item["actor"] for item in row["audit"]} == {str(UUID(int=100 + org))}
    assert list(row["runs"]) == ["demo-1"]
    return row["runs"]["demo-1"]


def test_offline_history_is_process_local():
    with worker() as (pid_a, a), worker() as (pid_b, b):
        assert pid_a != pid_b
        first = start(a, 1)
        assert first["status"] == "simulated" and first["artifacts"][0]["state"] == "open"
        empty(b, 1)
        empty(a, 2)
        failed = start(b, 1, unavailable=True)
        assert failed["status"] == "failed" and not failed.get("artifacts")
        assert b(1, UNDO, EVENT, 409)["error"]["code"] == "invalid_run"
        other = start(a, 2)
        assert check(a, 1, ["proposed", "simulated"]) == first
        rollback = a(1, UNDO, EVENT)
        assert rollback["status"] == "rolled_back" and rollback["artifacts"][0]["state"] == "void"
        assert a(1, UNDO, EVENT) == a(1, RUN, EVENT) == rollback
        assert check(a, 1, ["proposed", "simulated", "rolled_back"]) == rollback
        assert check(a, 2, ["proposed", "simulated"]) == other
        assert check(b, 1, ["proposed", "failed"]) == failed
        empty(b, 2)
        assert start(b, 2) == other
        assert b(2, UNDO, EVENT)["status"] == "rolled_back"
        assert check(a, 2, ["proposed", "simulated"]) == other
        assert check(b, 2, ["proposed", "simulated", "rolled_back"])["status"] == "rolled_back"

    with worker() as (_, fresh):
        empty(fresh, 1)
        empty(fresh, 2)
        replay = start(fresh, 1)
        assert replay["status"] == "simulated"
        assert replay["artifacts"][0]["id"] == first["artifacts"][0]["id"]
        assert check(fresh, 1, ["proposed", "simulated"]) == replay
