"""Regression coverage on the disposable tenant fixture, with no external integrations."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from app.models import Detection


@pytest.mark.parametrize("resource", ["detections", "audit-logs"])
def test_one_based_page_boundary(tenant, resource):
    url = f"/api/v1/{resource}"
    headers = tenant.headers["administrator"]
    first = tenant.client.get(url, headers=headers, params={"page": 1})
    assert first.status_code == 200
    assert first.json()["page"] == 1
    invalid = tenant.client.get(url, headers=headers, params={"page": 0})
    assert invalid.status_code == 422


def test_detection_pages_break_timestamp_ties_by_id(tenant):
    stamp = datetime.now(UTC)
    ids = sorted([uuid4(), uuid4()], reverse=True)
    with tenant.session() as db:
        for key in reversed(ids):
            db.add(Detection(
                id=key, organization_id=tenant.organization_id, created_at=stamp,
                title="Synthetic finding", fingerprint=str(key), severity="low",
                detector_kind="rule",
            ))
        db.commit()

    headers = tenant.headers["analyst"]
    pages = []
    for page in (1, 2):
        result = tenant.client.get(
            "/api/v1/detections", params={"page": page, "page_size": 1}, headers=headers,
        )
        assert result.status_code == 200
        pages.append(result.json()["items"][0]["id"])
    assert pages == [str(key) for key in ids]


def test_repeat_id_in_one_case_creates_one_link_per_finding(tenant):
    ids = [str(uuid4()), str(uuid4())]
    with tenant.session() as db:
        for fingerprint in ids:
            db.add(Detection(
                organization_id=tenant.organization_id, fingerprint=fingerprint,
                title="Synthetic finding", severity="low", detector_kind="rule",
            ))
        db.commit()
    headers = tenant.headers["analyst"]
    page = tenant.client.get("/api/v1/detections", headers=headers).json()
    a, b = [item["id"] for item in page["items"]]
    response = tenant.client.post(
        "/api/v1/cases", headers=headers,
        json={"title": "Synthetic review", "detection_ids": [a, b, a]},
    )
    assert response.status_code == 201
    assert sorted(row["id"] for row in response.json()["detections"]) == sorted([a, b])
