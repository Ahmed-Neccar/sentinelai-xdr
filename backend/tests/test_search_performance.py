"""Events API checks. Set SENTINEL_SEARCH_BENCH=1 for the larger timing run."""

import os
from datetime import UTC, datetime, timedelta, timezone
from math import ceil
from statistics import median
from time import perf_counter_ns
from uuid import uuid4

import pytest
from app.core.scale import BUDGET, event_window
from app.models import SecurityEvent
from sqlalchemy import create_engine, insert, text, update
from sqlalchemy.engine import make_url

START = datetime(2026, 1, 1, tzinfo=UTC)
BENCH = os.getenv("SENTINEL_SEARCH_BENCH") == "1"
SIZE = 20
URL = "/api/v1/events"


def _seed(org, count):
    ids = [uuid4() for _ in range(count)]
    rows = [
        {
            "id": key,
            "organization_id": org.organization_id,
            "event_time": START + timedelta(seconds=i),
            "host_id": f"lab-{i % 20:02d}",
            "event_type": "auth.failure" if i % 3 == 0 else "net.conn",
            "severity": "high" if i % 5 == 0 else "informational",
            "src_ip": f"192.0.2.{1 + i % 10}",
        }
        for i, key in enumerate(ids)
    ]
    with org.session() as db:
        for offset in range(0, count, 500):
            db.execute(insert(SecurityEvent), rows[offset : offset + 500])
        db.commit()
    return [str(key) for key in ids]


def _check(org, params, expected, page=1):
    start = perf_counter_ns()
    response = org.client.get(
        URL, headers=org.headers["analyst"], params={**params, "page_size": SIZE, "page": page}
    )
    elapsed = (perf_counter_ns() - start) / 1_000_000
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == len(expected)
    assert data["page"] == page
    actual = [row["id"] for row in data["items"]]
    assert actual == expected[(page - 1) * SIZE : page * SIZE]
    return elapsed


@pytest.mark.parametrize("count", [1000, 10000] if BENCH else [1000])
def test_event_search(tenant, other_tenant, count):
    ids = _seed(tenant, count)
    other = _seed(other_tenant, 100)
    _check(other_tenant, {"q": "LAB-00"}, other[::20][::-1])
    assert tenant.client.get(URL).status_code == 401
    newest = ids[::-1]
    host = ids[::20][::-1]
    low, high = START + timedelta(seconds=120), START + timedelta(seconds=720)
    window = {"from": low.isoformat(), "to": high.isoformat()}
    combined = {"event_type": "auth.failure", "severity": "high", "src_ip": "192.0.2.1"}
    matching = ids[120:721:30][::-1]
    plus_three = timezone(timedelta(hours=3))
    shifted = {
        "from": low.astimezone(plus_three).isoformat(),
        "to": high.astimezone(plus_three).isoformat(),
    }
    _check(tenant, {**combined, **shifted}, matching)
    _check(tenant, {**combined, **window}, matching, 2)
    for page in range(1, ceil(len(host) / SIZE) + 2):
        _check(tenant, {"q": "LAB-00"}, host, page)

    scenarios = [
        ("first", {}, newest, 1),
        ("last", {}, newest, ceil(count / SIZE)),
        ("text-host", {"q": "LAB-00"}, host, 1),
        ("exact-host", {"host_id": "lab-00"}, host, 1),
        ("text-type", {"q": "TH.FAIL"}, ids[::3][::-1], 1),
        ("combined", {**combined, **window}, matching, 1),
        ("no-match", {"q": "absent-value"}, [], 1),
    ]
    samples = {name: [] for name, *_ in scenarios}
    for iteration in range(33 if BENCH else 1):
        for name, params, expected, page in scenarios:
            ms = _check(tenant, params, expected, page)
            if iteration >= 3:
                samples[name].append(ms)
    if BENCH:
        for name, times in samples.items():
            p95 = sorted(times)[ceil(len(times) * 0.95) - 1]
            print(f"\nBENCH {count} {name} {len(times)} {median(times):.3f} {p95:.3f}")


@pytest.mark.skipif(not BENCH, reason="Opt-in PostgreSQL keyset plan rehearsal")
def test_keyset_query_plan(tenant, other_tenant):
    ids = _seed(tenant, 10000)
    # Deliberately include a larger neighboring tenant, with newer events,
    # rather than assuming an index choice from a mostly single-tenant table.
    neighbor_count = int(os.getenv("SENTINEL_SEARCH_PLAN_NEIGHBOR", "100000"))
    assert 1000 <= neighbor_count <= 100000
    _seed(other_tenant, neighbor_count)
    # Test-only option: refresh planner stats after the bulk synthetic seed,
    # without granting ANALYZE/table ownership to the restricted API role.
    admin_url = os.getenv("SENTINEL_SEARCH_PLAN_ADMIN_DSN")
    if admin_url:
        admin, runtime = make_url(admin_url), make_url(os.environ["MFA_TEST_DATABASE_URL"])
        assert admin.host in ("127.0.0.1", "localhost")
        assert (admin.host, admin.port, admin.database) == (
            runtime.host,
            runtime.port,
            runtime.database,
        )
        engine = create_engine(admin)
        try:
            with engine.begin() as db:
                db.execute(text("ANALYZE security_events"))
        finally:
            engine.dispose()

    def summarize(node):
        result = [(node["Node Type"], node.get("Index Name"))]
        for child in node.get("Plans", []):
            result.extend(summarize(child))
        return result

    plans = []
    with tenant.session() as db:
        assert (
            db.execute(
                text(
                    "SELECT 1 FROM pg_indexes WHERE tablename='security_events' "
                    "AND indexname='event_seek'"
                )
            ).scalar_one()
            == 1
        )
        db.execute(text(BUDGET))

        def run(sql, args):
            plan = db.execute(text("EXPLAIN (ANALYZE, FORMAT JSON) " + sql), args).scalar_one()
            plans.append((summarize(plan[0]["Plan"]), plan[0]["Execution Time"]))
            return db.execute(text(sql), args).mappings()

        page = event_window(run, tenant.organization_id, 100)
        assert [str(row["id"]) for row in page["items"]] == ids[-100:][::-1]
        assert page["has_more"]
        last = page["items"][-1]
        following = event_window(run, tenant.organization_id, 100, (last["event_time"], last["id"]))
        assert [str(row["id"]) for row in following["items"]] == ids[-200:-100][::-1]
        print(
            f"\nKeyset PostgreSQL plans (10,000 + {neighbor_count} neighbor rows, "
            f"refreshed stats={bool(admin_url)}, execution ms): {plans}"
        )
        # Normal planning is workload-dependent. Enforce the endpoint's actual
        # statement budget above; report indexes rather than forcing the SQL
        # planner. An independent plan-specific gate can opt into strict use.
        if os.getenv("SENTINEL_SEARCH_REQUIRE_SEEK") == "1":
            assert all(any(index == "event_seek" for _, index in plan) for plan, _ in plans), plans


@pytest.mark.skipif(
    os.getenv("SENTINEL_SEARCH_TIES") != "1", reason="Opt-in reproducer for issue #48"
)
def test_equal_timestamp_pages(tenant):
    ids = _seed(tenant, 1000)
    with tenant.session() as db:
        db.execute(
            update(SecurityEvent)
            .where(SecurityEvent.organization_id == tenant.organization_id)
            .values(event_time=START)
        )
        db.commit()
    discrepancies = []
    queries = [({}, ids), ({"q": "lab-"}, ids), ({"event_type": "auth.failure"}, ids[::3])]
    for params, expected in queries:
        seen = []
        for page in range(1, ceil(len(expected) / SIZE) + 1):
            response = tenant.client.get(
                URL,
                headers=tenant.headers["analyst"],
                params={**params, "page_size": SIZE, "page": page},
            )
            assert response.status_code == 200
            data = response.json()
            assert data["total"] == len(expected)
            seen.extend(row["id"] for row in data["items"])
        if len(seen) != len(expected) or set(seen) != set(expected):
            discrepancies.append((params, len(expected), len(seen), len(set(seen))))
    assert not discrepancies, discrepancies
