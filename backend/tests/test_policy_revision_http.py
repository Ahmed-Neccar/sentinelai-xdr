"""Tenant-isolated rule drafts and signed fleet delivery against migrated PostgreSQL."""

from uuid import UUID, uuid4

from app.models import AuditLog, DetectionRule, DetectionRuleVersion, SensorRegistration
from sqlalchemy import select
from tests.test_response_workflow_api import Sensor, _role


def test_rule_revision_draft_activate_rollback(tenant, other_tenant):
    with tenant.session() as db:
        rule = DetectionRule(rule_id="local-test", title="Local", current_version=1)
        db.add(rule)
        db.flush()
        pk = rule.id
        spec = {"threshold": 3, "window_seconds": 60, "match": {"event_type": "net.conn"}}
        db.add(DetectionRuleVersion(rule_pk=pk, version=1, severity="low", spec=spec))
        db.commit()
    path = f"/api/v1/rules/{pk}/"
    admin = tenant.headers["administrator"]
    post = tenant.client.post
    draft = {"expected_current": 1, "threshold": 4, "severity": "high"}
    url = path + "versions"
    assert post(url, headers=tenant.headers["analyst"], json=draft).status_code == 403
    denied = other_tenant.client.post(
        url, headers=other_tenant.headers["administrator"], json=draft
    )
    assert denied.status_code == 404
    for change in ({"threshold": True}, {"match": {}}, {"window_seconds": 0}):
        assert post(url, headers=admin, json=draft | change).status_code == 422
    assert post(url, headers=admin, json={"expected_current": 1}).status_code == 422
    created = post(url, headers=admin, json=draft)
    assert created.status_code == 201, created.text
    row = created.json()
    assert (row["current_version"], row["version"]) == (1, 2)
    assert row["spec"]["match"] == spec["match"]
    selection = {"expected_current": 1, "target": 2}
    preview = post(path + "preview", headers=admin, json=selection).json()
    assert "threshold" in preview["changed_fields"]
    assert post(path + "activate", headers=admin, json=selection).status_code == 200
    assert post(url, headers=admin, json=draft).status_code == 409
    rollback = {"expected_current": 2, "target": 1}
    assert post(path + "activate", headers=admin, json=rollback).status_code == 200
    next_draft = post(url, headers=admin, json={"expected_current": 1, "window_seconds": 90})
    assert next_draft.json()["version"] == 3
    assert next_draft.json()["spec"]["threshold"] == 3
    with tenant.session() as db:
        assert db.get(DetectionRule, pk).current_version == 1
        rows = db.scalars(
            select(DetectionRuleVersion).where(DetectionRuleVersion.rule_pk == pk)
        ).all()
        assert {r.version: r.spec for r in rows}[1] == spec
        audit = db.scalars(select(AuditLog).where(AuditLog.action == "rule.version_created"))
        assert {item.details["to"] for item in audit} == {2, 3}


def test_bulk_delivery_requires_signed_matching_revision(tenant, other_tenant):
    root = "/api/v1/ingest/live"
    registry = root + "/sensors"
    bulk = root + "/policies/bulk"
    admin = tenant.headers["administrator"]
    client = tenant.client

    def enroll(owner):
        with owner.session() as db:
            _role(db, "ingestion_service")
            db.commit()
        account = owner.client.post(
            registry + "/enrollment",
            headers=owner.headers["administrator"],
            json={"name": f"Test-{uuid4().hex[:8]}"},
        ).json()
        device = Sensor(owner.client, owner.slug, account["email"], account["password"])
        device.start([])
        return device

    def inventory():
        return {r["sensor_id"]: r for r in client.get(registry, headers=admin).json()}

    first, second, foreign = enroll(tenant), enroll(tenant), enroll(other_tenant)
    policy = {"batch_size": 7, "flush_seconds": 3}
    ids = [first.sensor_id, second.sensor_id]
    body = dict(policy, sensor_ids=ids)
    assert client.put(bulk, headers=tenant.headers["analyst"], json=body).status_code == 403
    for invalid, status in (([], 422), (ids * 2, 422), (ids + [foreign.sensor_id], 404)):
        reply = client.put(bulk, headers=admin, json=dict(body, sensor_ids=invalid))
        assert reply.status_code == status
    assert all(row["delivery_policy"] is None for row in inventory().values())
    result = client.put(bulk, headers=admin, json=body)
    assert result.status_code == 200, result.text
    revision = result.json()["revision"]
    path = f"{root}/{first.job_id}/heartbeat"
    assert first.post(path, {}).json()["policy_revision"] == revision
    ack = dict(policy, revision=revision)
    for stale in (dict(ack, revision=str(uuid4())), dict(ack, batch_size=8)):
        assert first.post(path, {"applied_policy": stale}).status_code == 200
        assert inventory()[first.sensor_id]["policy_applied_at"] is None
    for _ in range(2):
        assert first.post(path, {"applied_policy": ack}).status_code == 200
    rows = inventory()
    assert rows[first.sensor_id]["policy_applied_at"]
    assert rows[second.sensor_id]["policy_applied_at"] is None
    with tenant.session() as db:
        audit = db.scalars(select(AuditLog).where(AuditLog.action == "sensor.policy_applied"))
        assert audit.one().target_id == first.sensor_id
        device = db.get(SensorRegistration, UUID(second.sensor_id))
        device.status = "revoked"
        db.commit()
    assert client.put(bulk, headers=admin, json=body).status_code == 409
    assert inventory()[first.sensor_id]["policy_revision"] == revision
    assert first.post(f"{root}/{first.job_id}/finish", {}).status_code == 200
    first.start([])
    path = f"{root}/{first.job_id}/heartbeat"
    assert inventory()[first.sensor_id]["policy_applied_at"] is None
    assert first.post(path, {}).json()["policy_revision"] == revision
    assert first.post(path, {"applied_policy": ack}).status_code == 200
    assert inventory()[first.sensor_id]["policy_applied_at"]
    single = f"{registry}/{first.sensor_id}/policy"
    assert client.put(single, headers=admin, json=policy).status_code == 200
    assert first.post(path, {"applied_policy": ack}).json()["policy_revision"] != revision
    assert inventory()[first.sensor_id]["policy_applied_at"] is None
