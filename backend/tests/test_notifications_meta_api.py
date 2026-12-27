from app.models import AuditLog
from sqlalchemy import select

HOOK = "https://hooks.example.com/services/T000/B000/not-a-real-token"
CHANNELS = "/api/v1/notification-channels"


def test_notification_channel_crud_and_test_queue(tenant) -> None:
    client, h = tenant.client, tenant.headers
    admin = h["administrator"]
    body = {"name": "ops", "kind": "slack", "target": {"url": HOOK}, "min_severity": "high"}
    assert client.post(CHANNELS, headers=h["analyst"], json=body).status_code == 403
    created = client.post(CHANNELS, headers=admin, json=body)
    assert created.status_code == 201, created.text
    channel = created.json()
    assert HOOK not in created.text and "target" not in channel
    assert client.post(CHANNELS, headers=admin, json=body).status_code == 409
    insecure = {**body, "name": "bad", "target": {"url": "http://hooks.example.com/x"}}
    assert client.post(CHANNELS, headers=admin, json=insecure).status_code == 422

    listing = client.get(CHANNELS, headers=h["analyst"]).json()
    assert [c["name"] for c in listing] == ["ops"]
    assert client.get(CHANNELS, headers=h["auditor"]).status_code == 403

    url = f"{CHANNELS}/{channel['id']}"
    assert client.patch(url, headers=admin, json={}).status_code == 400
    patched = client.patch(
        url, headers=admin, json={"min_severity": "critical", "include_summary": True}
    )
    assert patched.status_code == 200 and patched.json()["min_severity"] == "critical"

    queued = client.post(f"{url}/test", headers=admin)
    assert queued.status_code == 202
    receipt = f"{url}/tests/{queued.json()['delivery_id']}"
    assert client.get(receipt, headers=h["analyst"]).status_code == 403
    assert client.get(receipt, headers=admin).json()["status"] == "pending"
    assert client.get(f"{url}/tests/{channel['id']}", headers=admin).status_code == 404
    assert client.post(f"{url}/test", headers=admin).status_code == 409
    client.patch(url, headers=admin, json={"enabled": False})
    assert client.post(f"{url}/test", headers=admin).status_code == 409

    assert client.delete(url, headers=h["analyst"]).status_code == 403
    assert client.delete(url, headers=admin).status_code == 204
    assert client.delete(url, headers=admin).status_code == 404
    with tenant.session() as db:
        actions = set(
            db.scalars(
                select(AuditLog.action).where(AuditLog.action.like("notification_channel.%"))
            )
        )
    assert {
        "notification_channel.created",
        "notification_channel.updated",
        "notification_channel.deleted",
    } <= actions


def test_dashboard_reports_settings_and_audit_log(tenant) -> None:
    client, h = tenant.client, tenant.headers
    summary = client.get("/api/v1/dashboard/summary", headers=h["analyst"])
    assert summary.status_code == 200
    assert summary.json()["event_count"] == 0 and summary.json()["open_cases"] == 0

    csv = client.get("/api/v1/reports/summary?format=csv", headers=h["analyst"])
    assert csv.status_code == 200 and csv.text.splitlines()[0] == "metric,value"
    assert client.get("/api/v1/reports/summary", headers=h["analyst"]).json()["limitations"]

    current = client.get("/api/v1/settings", headers=h["analyst"]).json()
    assert current["response_automation"] == "disabled"
    forbidden = client.patch("/api/v1/settings", headers=h["analyst"], json={"retention_days": 30})
    assert forbidden.status_code == 403
    admin = h["administrator"]
    changed = client.patch(
        "/api/v1/settings", headers=admin, json={"retention_days": 45, "upload_retention_days": 7}
    )
    assert changed.status_code == 200
    assert changed.json()["retention_days"] == 45
    assert changed.json()["upload_retention_days"] == 7
    assert (
        client.patch("/api/v1/settings", headers=admin, json={"retention_days": 0}).status_code
        == 422
    )
    too_long = {"upload_retention_days": 99999}
    assert client.patch("/api/v1/settings", headers=admin, json=too_long).status_code == 422

    client.post("/api/v1/cases", headers=h["analyst"], json={"title": "Audited"})
    logs = client.get("/api/v1/audit-logs?page_size=100", headers=h["auditor"])
    assert logs.status_code == 200
    actions = [row["action"] for row in logs.json()["items"]]
    assert "case.create" in actions and "auth.login" in actions
    assert client.get("/api/v1/audit-logs", headers=h["analyst"]).status_code == 403


def test_provider_receipts_are_scoped(tenant, other_tenant):
    from app.notifications.service import deliver_pending

    client = tenant.client
    admin = tenant.headers["administrator"]
    urls = []
    mail = {"from": "ops@example.org", "to": "team@example.org", "api_key": "x" * 32}
    for kind, target in (("teams", {"url": HOOK}), ("email", mail)):
        body = {"name": kind, "kind": kind, "target": target}
        created = client.post(CHANNELS, headers=admin, json=body)
        assert created.status_code == 201
        channel = f"{CHANNELS}/{created.json()['id']}"
        queued = client.post(channel + "/test", headers=admin)
        assert queued.status_code == 202
        urls.append((channel, queued.json()["delivery_id"]))
    seen = []

    def isolated(kind, target, message):
        assert target == (mail if kind == "email" else {"url": HOOK})
        seen.append(kind)

    with tenant.session() as db:
        assert deliver_pending(db, sender=isolated)["sent"] == 2
    assert sorted(seen) == ["email", "teams"]
    for channel, key in urls:
        url = f"{channel}/tests/{key}"
        result = client.get(url, headers=admin)
        assert result.json()["status"] == "sent" and result.json()["sent_at"]
        assert mail["api_key"] not in result.text and HOOK not in result.text
        assert client.get(url, headers=other_tenant.headers["administrator"]).status_code == 404
    assert client.get(f"{urls[0][0]}/tests/{urls[1][1]}", headers=admin).status_code == 404
    channel = urls[0][0]
    pending = client.post(channel + "/test", headers=admin).json()
    assert client.patch(channel, headers=admin, json={"enabled": False}).is_success
    with tenant.session() as db:
        assert deliver_pending(db, sender=isolated)["dropped"] == 1
    url = f"{channel}/tests/{pending['delivery_id']}"
    assert client.get(url, headers=admin).json()["status"] == "dropped"
    assert len(seen) == 2
