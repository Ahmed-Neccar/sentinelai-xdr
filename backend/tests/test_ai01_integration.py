from datetime import UTC, datetime, timedelta

from app.core.config import settings
from app.models import DetectionRule, DetectionRuleVersion, SecurityEvent


def test_scoped_search_evidence_and_rule_rollback(tenant, other_tenant, monkeypatch):
    stamp = datetime.now(UTC) - timedelta(hours=1)
    for t in (tenant, other_tenant):
        with t.session() as db:
            db.add(
                SecurityEvent(
                    event_time=stamp,
                    event_type="login",
                    host_id="pc1",
                    severity="low",
                    attributes={},
                    raw_payload={},
                    dedup_key="example",
                )
            )
            db.commit()
    with tenant.session() as db:
        rule = DetectionRule(rule_id="sample", title="sample", current_version=2)
        db.add(rule)
        db.flush()
        rid = rule.id
        for v in (1, 2):
            db.add(
                DetectionRuleVersion(rule_pk=rid, version=v, severity="low", spec={"threshold": v})
            )
        db.commit()

    def post(t, path, data, role="analyst"):
        return t.client.post("/api/v1/" + path, headers=t.headers[role], json=data)

    result = post(tenant, "event-search", {"host": "pc1"})
    assert result.status_code == 200 and result.json()["total"] == 1
    monkeypatch.setattr(settings, "assistant_enabled", True)
    response = post(tenant, "assistant/events", result.json()["criteria"]).json()
    assert response["matched"] == 1
    path = response["sources"][0]["href"]
    assert tenant.client.get(path, headers=tenant.headers["analyst"]).status_code == 200
    assert other_tenant.client.get(path, headers=other_tenant.headers["analyst"]).status_code == 404
    path = f"rules/{rid}/"
    payload = {"target": 1, "expected_current": 2}
    assert post(other_tenant, path + "activate", payload, "administrator").status_code == 404
    assert post(tenant, path + "preview", payload, "administrator").json()["changed_fields"] == [
        "threshold"
    ]
    assert post(tenant, path + "activate", payload, "administrator").status_code == 200
    assert post(tenant, path + "activate", payload, "administrator").status_code == 409
    assert (
        post(
            tenant, path + "activate", {"target": 2, "expected_current": 1}, "administrator"
        ).status_code
        == 200
    )
