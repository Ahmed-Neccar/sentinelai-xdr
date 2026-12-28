"""Independent CR-06 offset contract; only existing synthetic PG/ASGI fixtures."""

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

from app.core.lifecycle import restore, sweep
from app.db.session import engine
from app.models import SecurityEvent
from sqlalchemy import event, select, text

NOW = datetime(2026, 2, 18, 12, 0, tzinfo=UTC)
KEEP = 5
ARCHIVE = 10
PATH = "/api/v1/events"
ZONE = timezone(timedelta(hours=-4))
SRC = "192.0.2.10"
DST = "198.51.100.20"


def _at(minute):
    return NOW + timedelta(minutes=minute)


def _filters():
    return {
        "event_type": "fixture.signal", "src_ip": SRC, "dst_ip": DST,
        "severity": "high", "q": "MARKER",
        "from": _at(0).astimezone(ZONE).isoformat(),
        "to": _at(9).isoformat(),
    }


def _seed(org, short=False):
    ledger = {}

    def add(label, minute, age=1, **changes):
        ledger[label] = {
            "id": uuid4(), "organization_id": org.organization_id,
            "event_time": _at(minute), "ingested_at": NOW - timedelta(days=age),
            "event_type": "fixture.signal", "src_ip": SRC, "dst_ip": DST,
            "severity": "high", "host_id": "marker-fixture",
            "dedup_key": label,
        } | changes

    if short:
        add("other-a", 9)
        add("other-b", 4)
        add("other-c", 4)
        add("other-excluded", 3, severity="low")
    else:
        # Seven matching rows, including one timestamp tie and both inclusive time limits.
        add("top", 9)
        add("archive-upper", 8, 7)
        add("middle", 7)
        add("expired", 6, 20)
        add("tie", 6)
        add("archive-lower", 5, 10)
        add("old-event-new-receipt", 0)
        # Isolate each filter so count/page divergence cannot hide behind a shared filter.
        add("wrong-type", 6, event_type="fixture.other")
        add("wrong-src", 6, src_ip="192.0.2.11")
        add("wrong-dst", 6, dst_ip="198.51.100.21")
        add("wrong-severity", 6, severity="low")
        add("wrong-q", 6, host_id="unmatched-fixture")
        add("outside-before", -1)
        add("outside-after", 10)
    with org.session() as db:
        role = db.execute(text(
            "SELECT current_user,rolsuper,rolbypassrls FROM pg_roles "
            "WHERE rolname=current_user"
        )).one()
        assert tuple(role) == ("sentinel_runtime", False, False)
        assert db.scalar(text("SHOW transaction_isolation")) == "read committed"
        db.add_all([SecurityEvent(**row) for row in reversed(list(ledger.values()))])
        db.commit()
    return ledger


def _oracle(ledger, live, filters, page, size):
    rows = [row for label, row in ledger.items() if label in live]
    for field in ("event_type", "src_ip", "dst_ip", "severity", "host_id"):
        if field in filters:
            rows = [row for row in rows if row[field] == filters[field]]
    if "q" in filters:
        term = filters["q"].casefold()
        rows = [row for row in rows if term in row["event_type"].casefold()
                or term in row["host_id"].casefold()]
    if "from" in filters:
        rows = [row for row in rows
                if row["event_time"] >= datetime.fromisoformat(filters["from"])]
    if "to" in filters:
        rows = [row for row in rows
                if row["event_time"] <= datetime.fromisoformat(filters["to"])]
    rows.sort(key=lambda row: (row["event_time"], row["id"]), reverse=True)
    page, size = max(page, 1), min(max(size, 1), 100)
    return len(rows), rows[(page - 1) * size:page * size], page, size


def _get(org, filters, page=1, size=20):
    result = org.client.get(PATH, headers=org.headers["auditor"],
                            params={**filters, "page": page, "page_size": size})
    assert result.status_code == 200
    return result.json()


def _assert_page(body, ledger, live, filters, page, size):
    total, rows, expected_page, expected_size = _oracle(ledger, live, filters, page, size)
    assert (body["total"], body["page"], body["page_size"]) == (
        total, expected_page, expected_size
    )
    assert [item["id"] for item in body["items"]] == [str(row["id"]) for row in rows]
    assert len({item["id"] for item in body["items"]}) == len(rows)
    for item, row in zip(body["items"], rows, strict=True):
        assert datetime.fromisoformat(item["event_time"]) == row["event_time"]
        assert datetime.fromisoformat(item["ingested_at"]) == row["ingested_at"]
        assert (item["event_type"], item["host_id"], item["severity"]) == (
            row["event_type"], row["host_id"], row["severity"]
        )


def _storage(org, ledger, live, archived):
    with org.session() as db:
        current = db.execute(
            select(SecurityEvent.id, SecurityEvent.event_time, SecurityEvent.ingested_at)
        ).all()
        removed = db.execute(text("SELECT id,event_time,ingested_at FROM event_archive")).all()
    for actual, labels in ((current, live), (removed, archived)):
        assert {tuple(row) for row in actual} == {
            (ledger[label]["id"], ledger[label]["event_time"], ledger[label]["ingested_at"])
            for label in labels
        }


def _sweep(org):
    with org.session() as db:
        outcome = sweep(lambda sql, args: db.execute(text(sql), args),
                        org.organization_id, NOW, KEEP, ARCHIVE, 100)
        db.commit()
    return outcome


def _restore(org, ledger, labels):
    with org.session() as db:
        results = [
            restore(lambda sql, args: db.execute(text(sql), args),
                    org.organization_id, ledger[label]["id"], NOW, KEEP, ARCHIVE)
            for label in labels
        ]
        db.commit()
    return results


@contextmanager
def _boundary(change):
    """After the actual count-containing statement, commit in another DB session."""
    statements, commits = [], []
    inside_writer = False

    def observe(_conn, _cursor, statement, *_args):
        nonlocal inside_writer
        sql = statement.lower().lstrip()
        if inside_writer or not sql.startswith("select") or "security_events" not in sql:
            return
        statements.append(sql)
        if "count(" in sql and not commits:
            inside_writer = True
            try:
                commits.append(change())
            finally:
                inside_writer = False

    event.listen(engine, "after_cursor_execute", observe)
    try:
        yield statements, commits
    finally:
        event.remove(engine, "after_cursor_execute", observe)


def test_ai05_cr06_filter_order_total_page_matrix(tenant, other_tenant):
    a, b = _seed(tenant), _seed(other_tenant, short=True)
    combined = _filters()
    cases = [
        ({}, 1, 4), ({}, 2, 4),
        (combined, 1, 3), (combined, 2, 3), (combined, 3, 3),
        (combined, 100_000, 3), (combined, 0, 0), (combined, 1, 999),
        ({"event_type": "fixture.absent"}, 99_999, 1),
        ({"host_id": "marker-fixture"}, 1, 100),
        ({"q": "MARKER"}, 1, 100),
        ({"src_ip": SRC}, 1, 100), ({"dst_ip": DST}, 1, 100),
        ({"severity": "high"}, 1, 100),
        ({"from": _at(0).isoformat(), "to": _at(9).isoformat()}, 1, 100),
        ({**combined, "from": _at(0).isoformat()}, 1, 100),
    ]
    for org, ledger in ((tenant, a), (other_tenant, b)):
        for filters, page, size in cases:
            _assert_page(_get(org, filters, page, size), ledger, set(ledger),
                         filters, page, size)
        _storage(org, ledger, set(ledger), set())


def test_ai05_cr06_archive_and_expiry_shift_second_page(tenant, other_tenant):
    a, b = _seed(tenant), _seed(other_tenant, short=True)
    filters = _filters()
    before = set(a)
    after = before - {"archive-upper", "archive-lower", "expired"}
    with _boundary(lambda: _sweep(tenant)) as (statements, commits):
        racing = _get(tenant, filters, page=2, size=3)
    assert commits == [{"archived": 2, "deleted": 1, "purged": 0}]
    _storage(tenant, a, after, {"archive-upper", "archive-lower"})
    _storage(other_tenant, b, set(b), set())
    _assert_page(_get(tenant, filters, 2, 3), a, after, filters, 2, 3)
    _assert_page(_get(other_tenant, filters, 2, 3), b, set(b), filters, 2, 3)
    # Old total and old page must both come from the statement preceding the commit.
    _assert_page(racing, a, before, filters, 2, 3)
    assert len(statements) == 1


def test_ai05_cr06_restore_commit_cannot_fill_old_empty_page(tenant, other_tenant):
    a, b = _seed(tenant), _seed(other_tenant, short=True)
    archived = {"archive-upper", "archive-lower"}
    pre = set(a) - archived - {"expired"}
    assert _sweep(tenant) == {"archived": 2, "deleted": 1, "purged": 0}
    filters = _filters()
    old = _get(tenant, filters, 3, 2)
    _assert_page(old, a, pre, filters, 3, 2)
    assert (old["total"], old["items"]) == (4, [])
    with _boundary(lambda: _restore(tenant, a, sorted(archived))) as (statements, commits):
        racing = _get(tenant, filters, 3, 2)
    assert commits == [[True, True]]
    post = pre | archived
    _storage(tenant, a, post, set())
    _storage(other_tenant, b, set(b), set())
    fresh = _get(tenant, filters, 3, 2)
    _assert_page(fresh, a, post, filters, 3, 2)
    assert (fresh["total"], len(fresh["items"])) == (6, 2)
    _assert_page(_get(tenant, filters, 100_000, 2), a, post, filters, 100_000, 2)
    _assert_page(_get(other_tenant, filters, 1, 2), b, set(b), filters, 1, 2)
    _assert_page(racing, a, pre, filters, 3, 2)
    assert len(statements) == 1
