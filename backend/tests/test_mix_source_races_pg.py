"""Independent, simultaneous source-write test on disposable tenant fixtures."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from app.api.v1 import ingest
from app.main import app
from app.models import AuditLog, DataSource
from fastapi.testclient import TestClient
from sqlalchemy import func, select

PATH = "/api/v1/data-sources"


@pytest.mark.parametrize("operation", ["create", "rename"])
def test_competing_same_tenant_source_names(tenant, other_tenant, monkeypatch, operation):
    admin = tenant.headers["administrator"]
    other_admin = other_tenant.headers["administrator"]
    name = "independent-race"
    payload = {"name": name, "source_type": "file"}
    remote = other_tenant.client.post(PATH, headers=other_admin, json=payload)
    assert remote.status_code == 201
    ids = []
    if operation == "rename":
        for label in ("original-a", "original-b"):
            response = tenant.client.post(
                PATH, headers=admin, json={**payload, "name": label, "config": {"tag": label}}
            )
            assert response.status_code == 201
            ids.append(response.json()["id"])

    with tenant.session() as db:
        before = db.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.action == "datasource.create")
        )

    # Both actual requests reach the transaction-commit boundary before either proceeds.
    barrier = Barrier(2)
    original_commit = ingest._commit_source

    def synchronized_commit(db):
        barrier.wait(timeout=20)
        original_commit(db)

    monkeypatch.setattr(ingest, "_commit_source", synchronized_commit)

    def send(index):
        with TestClient(app, raise_server_exceptions=False) as client:
            if operation == "create":
                return client.post(PATH, headers=admin, json=payload)
            return client.patch(f"{PATH}/{ids[index]}", headers=admin, json=payload)

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(send, range(2)))

    expected = 201 if operation == "create" else 200
    assert sorted(response.status_code for response in responses) == [expected, 409]
    loser = next(response for response in responses if response.status_code == 409)
    assert loser.json()["error"]["code"] == "source_name_conflict"
    winner = next(response.json() for response in responses if response.status_code == expected)
    with tenant.session() as db:
        names = db.scalars(select(DataSource.name)).all()
        assert names.count(name) == 1
        after = db.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.action == "datasource.create")
        )
        assert after - before == (1 if operation == "create" else 0)
    if operation == "rename":
        assert winner["id"] in ids
        for index, sid in enumerate(ids):
            current = tenant.client.get(f"{PATH}/{sid}", headers=admin).json()
            assert current["config"] == {"tag": ("original-a", "original-b")[index]}
            assert current["name"] == (
                name if sid == winner["id"] else ("original-a", "original-b")[index]
            )
    assert other_tenant.client.get(f"{PATH}/{remote.json()['id']}", headers=other_admin).json() == (
        remote.json()
    )
    assert tenant.client.get(
        f"{PATH}/{remote.json()['id']}", headers=admin
    ).status_code == 404
