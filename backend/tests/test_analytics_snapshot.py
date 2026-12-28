"""Real ASGI and PostgreSQL. Scores below are the consumer contract, not API fields."""

import csv
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from app.db.session import engine
from app.main import app
from app.models import Case, Detection, SecurityEvent
from fastapi.testclient import TestClient
from sqlalchemy import event

ROOT = "/api/v1/"
SUMMARIES = ("dashboard/summary", "reports/summary")
FEED = "detections?page_size=30"
WEIGHTS = {"critical": 40, "high": 20, "medium": 8, "low": 2, "informational": 0}


def read(t, path):
    response = t.client.get(ROOT + path, headers=t.headers["analyst"])
    assert response.status_code == 200
    return response.json()


def seed(t, stamp, severity, *, finding=True, receipt=None):
    key = uuid4()
    with t.session() as db:
        db.add(SecurityEvent(
            organization_id=t.organization_id, id=key, event_time=stamp,
            ingested_at=receipt or stamp + timedelta(seconds=4),
            severity=severity, host_id=t.slug, event_type="lab",
        ))
        if finding:
            db.add(Detection(
                organization_id=t.organization_id, fingerprint=str(key), created_at=stamp,
                title=t.slug, severity=severity, detector_kind="rule",
            ))
        db.commit()
    return str(key)


def check(t, events, levels, score, high_fraction, newest=None, open_cases=0):
    counts = dict(event_count=events, detection_count=len(levels), open_cases=open_cases)
    for path in SUMMARIES:
        start = datetime.now(UTC)
        result = read(t, path)
        assert start <= datetime.fromisoformat(result["generated_at"]) <= datetime.now(UTC)
        assert {key: result[key] for key in counts} == counts
        dist = result["severity_distribution"]
        assert dist == dict(Counter(levels))
        assert sum(dist.values()) == result["detection_count"]
        fraction = dist.get("high", 0) / len(levels) if levels else None
        assert fraction == high_fraction
        ingestion = result["ingestion"]
        if newest is None:
            assert ingestion["latest_event_at"] is ingestion["latest_ingested_at"] is None
        else:
            assert datetime.fromisoformat(ingestion["latest_event_at"]) == newest
            assert datetime.fromisoformat(ingestion["latest_ingested_at"]) == newest + timedelta(
                seconds=4
            )
    report = t.client.get(ROOT + "reports/summary?format=csv", headers=t.headers["analyst"])
    assert report.status_code == 200
    assert dict(csv.reader(report.text.splitlines()[1:])) == {k: str(v) for k, v in counts.items()}
    feed = read(t, FEED)
    assert feed["total"] == len(levels)
    assert [d["severity"] for d in feed["items"]] == levels[:30]
    assert all(d["title"] == t.slug for d in feed["items"])
    assert min(100, sum(WEIGHTS[d["severity"]] for d in feed["items"])) == score


def test_empty_event_only_and_high(tenant, other_tenant):
    stamp = datetime.now(UTC) - timedelta(minutes=1)
    seed(other_tenant, stamp, "critical")
    check(tenant, 0, [], 0, None)
    seed(tenant, stamp, "high", finding=False)
    check(tenant, 1, [], 0, None, stamp)
    seed(tenant, stamp, "high")
    check(tenant, 2, ["high"], 20, 1, stamp)
    check(other_tenant, 1, ["critical"], 40, 0, stamp)


def test_windows_and_delayed_receipt(tenant):
    now = datetime.now(UTC)
    recent = now - timedelta(minutes=15)
    older = now - timedelta(hours=3)
    old = now - timedelta(days=10)
    a = seed(tenant, old, "low")
    check(tenant, 1, ["low"], 2, 0, old)
    b = seed(tenant, recent, "low")
    c = seed(tenant, older, "high", receipt=now)
    with tenant.session() as db:
        for state in ("new", "investigating", "closed"):
            db.add(Case(organization_id=tenant.organization_id, title="lab", status=state))
        db.commit()
    check(tenant, 3, ["low", "high", "low"], 24, 1 / 3, recent, 2)
    fixed = dict(range="fixed", start=older.isoformat(), end=recent.isoformat())
    for criteria, keys in (
        ({"range": "1h"}, [b]), ({"range": "24h"}, [b, c]),
        ({"range": "7d"}, [b, c]), ({"range": "all"}, [b, c, a]), (fixed, [c]),
    ):
        response = tenant.client.post(
            ROOT + "event-search", headers=tenant.headers["analyst"], json=criteria,
        )
        assert response.status_code == 200
        result = response.json()
        assert result["total"] == len(keys)
        assert [row["id"] for row in result["items"]] == keys
        assert datetime.fromisoformat(result["as_of"]) >= now
    result = tenant.client.get(
        ROOT + "events", headers=tenant.headers["analyst"],
        params={"from": older.isoformat(), "to": recent.isoformat()},
    ).json()
    assert result["total"] == 2
    assert [row["id"] for row in result["items"]] == [b, c]


def test_latest_thirty(tenant):
    now = datetime.now(UTC)
    seed(tenant, now - timedelta(days=20), "critical")
    for i in range(30):
        seed(tenant, now - timedelta(minutes=i + 1), "low")
    check(tenant, 31, ["low"] * 30 + ["critical"], 60, 0, now - timedelta(minutes=1))


@contextmanager
def during_query(listener):
    event.listen(engine, "before_cursor_execute", listener)
    try:
        yield
    finally:
        event.remove(engine, "before_cursor_execute", listener)


@pytest.mark.parametrize("path", SUMMARIES)
def test_summary_during_commit(tenant, path):
    stamp = datetime.now(UTC) - timedelta(minutes=5)
    inserted = []

    def commit_before_group(conn, cursor, statement, *args):
        if not inserted and "group by detections.severity" in statement.lower():
            inserted.append(seed(tenant, stamp, "high"))

    with during_query(commit_before_group):
        data = read(tenant, path)
    assert len(inserted) == 1
    assert data["severity_distribution"] == {"high": 1}
    assert datetime.fromisoformat(data["ingestion"]["latest_event_at"]) == stamp
    assert (data["event_count"], data["detection_count"]) == (1, 1)
    check(tenant, 1, ["high"], 20, 1, stamp)


@pytest.mark.parametrize("path", (*SUMMARIES, FEED))
def test_failed_query_is_not_success(tenant, path):
    seen = []

    def fail(conn, cursor, statement, *args):
        if "from detections" in statement.lower() and not seen:
            seen.append(True)
            cursor.execute("SELECT 1 / 0")

    with during_query(fail):
        response = TestClient(app, raise_server_exceptions=False).get(
            ROOT + path, headers=tenant.headers["analyst"]
        )
    assert seen and response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert "division by zero" not in response.text
    assert set(response.json()) == {"error"}
    assert read(tenant, path)
