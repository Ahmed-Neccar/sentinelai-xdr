"""Run alongside test_mfa_api_flow, test_oidc, test_session_security and test_audit_chain."""


def test_denied_write_preserves_case_and_both_audit_chains(tenant, other_tenant):
    client = tenant.client
    analyst = tenant.headers["analyst"]
    auditor = tenant.headers["auditor"]
    created = client.post("/api/v1/cases", headers=analyst, json={"title": "Synthetic case"})
    assert created.status_code in (200, 201)
    url = "/api/v1/cases/" + created.json()["id"]
    before = client.get(url, headers=analyst)
    assert before.status_code == 200
    assert before.json()["status"] != "resolved"
    assert client.patch(url, headers=auditor, json={"status": "resolved"}).status_code == 403
    foreign = other_tenant.headers["analyst"]
    assert other_tenant.client.get(url, headers=foreign).status_code == 404
    denied = other_tenant.client.patch(url, headers=foreign, json={"status": "investigating"})
    assert denied.status_code == 404
    assert client.get(url, headers=analyst).json()["status"] == before.json()["status"]
    for org in (tenant, other_tenant):
        report = org.client.get("/api/v1/audit-logs/integrity", headers=org.headers["auditor"])
        assert report.status_code == 200
        assert report.json()["ok"] is True
        assert report.json()["broken_at"] == []
