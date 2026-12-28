"""CR-06/W037: live cursor and per-response count under real PG retention commits."""
from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID, uuid5

from app.core.lifecycle import restore, sweep
from app.db.session import engine
from app.models import SecurityEvent
from sqlalchemy import event, insert, select, text

CLOCK = datetime(2026, 12, 28, 20, 0, tzinfo=UTC)
DAYS = 7
ARCHIVE = 10
US = timedelta(microseconds=1)
OFFSET = timezone(timedelta(hours=3))
EVENTS = "/api/v1/events"
WINDOW = "/api/v1/event-window"


def _seed(owner):
    cutoff = CLOCK - timedelta(days=DAYS)
    expiry = cutoff - timedelta(days=ARCHIVE)
    # Retention uses receipt, not event time: late-arriving old events stay; newer events
    # with expired receipts go. Exact boundaries are inclusive for keep/archive.
    values = [
        ("fresh", CLOCK + timedelta(seconds=1), CLOCK),
        ("archive-cursor", CLOCK - timedelta(seconds=1), cutoff - US),
        ("archive-below", CLOCK - timedelta(seconds=2), expiry),
        ("expired", CLOCK - timedelta(seconds=3), expiry - US),
        ("delayed", CLOCK - timedelta(days=30), cutoff),
        ("outside", CLOCK - timedelta(days=31), CLOCK),
    ]
    rows = {
        label: {
            "id": uuid5(owner.organization_id, "cr06-" + label),
            "organization_id": owner.organization_id,
            "event_time": stamp,
            "ingested_at": receipt.astimezone(OFFSET),
            "event_type": "cr06.lab",
            "host_id": label,
            "severity": "informational",
        }
        for label, stamp, receipt in values
    }
    with owner.session() as db:
        db.execute(insert(SecurityEvent), list(reversed(list(rows.values()))))
        db.commit()
    return rows


def _get(owner, path, **params):
    response = owner.client.get(path, headers=owner.headers["analyst"], params=params)
    assert response.status_code == 200, response.text
    return response.json()


def _ids(body):
    return [UUID(item["id"]) for item in body["items"]]


def _keys(rows, *labels):
    return [rows[label]["id"] for label in labels]


def _sweep(db, owner):
    return sweep(
        lambda sql, args: db.execute(text(sql), args),
        owner.organization_id, CLOCK, DAYS, ARCHIVE, 100,
    )


def _assert_storage(owner, rows, live, archive):
    with owner.session() as db:
        current = db.execute(
            select(SecurityEvent.id, SecurityEvent.event_time, SecurityEvent.ingested_at)
        ).all()
        archived = db.execute(text("SELECT id,event_time,ingested_at FROM event_archive")).all()
    for actual, labels in ((current, live), (archived, archive)):
        expected = {
            (rows[label]["id"], rows[label]["event_time"], rows[label]["ingested_at"])
            for label in labels
        }
        assert {tuple(item) for item in actual} == expected


def _filtered(owner, *, offset=False, page=1):
    zone = OFFSET if offset else UTC
    return _get(
        owner, EVENTS, page=page, page_size=20, event_type="cr06.lab",
        **{
            "from": (CLOCK - timedelta(days=30)).astimezone(zone).isoformat(),
            "to": (CLOCK + timedelta(seconds=1)).astimezone(zone).isoformat(),
        },
    )


def test_cr06_cursor_across_retention_and_restore(tenant, other_tenant):
    own, foreign = _seed(tenant), _seed(other_tenant)
    first = _get(tenant, WINDOW, size=2)
    assert _ids(first) == _keys(own, "fresh", "archive-cursor")
    assert first["has_more"] is True
    last = first["items"][-1]
    cursor = {
        "before_time": datetime.fromisoformat(last["event_time"]).astimezone(OFFSET).isoformat(),
        "before_id": last["id"],
    }

    # Read a continuation while the separate transaction holds uncommitted archive/deletes.
    with tenant.session() as db:
        assert _sweep(db, tenant) == {"archived": 2, "deleted": 1, "purged": 0}
        old = _get(tenant, WINDOW, size=2, **cursor)
        assert _ids(old) == _keys(own, "archive-below", "expired")
        assert old["has_more"] is True
        db.commit()

    # No multi-request snapshot: after commit those rows disappear; even a removed cursor
    # remains a valid exclusive position in (event_time, id).
    following = _get(tenant, WINDOW, size=2, **cursor)
    assert _ids(following) == _keys(own, "delayed", "outside")
    assert following["has_more"] is False
    _assert_storage(
        tenant, own, ("fresh", "delayed", "outside"), ("archive-cursor", "archive-below")
    )

    with tenant.session() as db:
        for label in ("archive-cursor", "archive-below"):
            assert restore(
                lambda sql, args: db.execute(text(sql), args),
                tenant.organization_id, own[label]["id"], CLOCK, DAYS, ARCHIVE,
            )
        # An exact-expiry archive can be restored; it is not visible before commit.
        assert _get(tenant, WINDOW, size=2, **cursor) == following
        db.commit()

    after = _get(tenant, WINDOW, size=2, **cursor)
    assert _ids(after) == _keys(own, "archive-below", "delayed")
    assert after["has_more"] is True
    last = after["items"][-1]
    finish = _get(tenant, WINDOW, size=2, before_time=last["event_time"], before_id=last["id"])
    assert _ids(finish) == _keys(own, "outside")
    assert finish["has_more"] is False
    _assert_storage(tenant, own, set(own) - {"expired"}, ())
    _assert_storage(other_tenant, foreign, foreign, ())
    assert _ids(_get(other_tenant, WINDOW, size=20)) == _keys(foreign, *foreign)


def test_cr06_offset_count_and_items_share_statement_snapshot(tenant, other_tenant):
    own, foreign = _seed(tenant), _seed(other_tenant)
    expected = _keys(own, "fresh", "archive-cursor", "archive-below", "expired", "delayed")
    before = _filtered(tenant)
    assert before["total"] == len(expected)
    assert _ids(before) == expected
    assert _filtered(tenant, offset=True) == before
    commits = []

    def after_count(_conn, _cursor, statement, *_args):
        # Exactly after the SELECT containing the count has executed, not a mocked result.
        # PG's statement snapshot is already chosen; a second connection commits retention
        # before this HTTP request can issue any subsequent items query.
        sql = statement.lower()
        if commits or "count(" not in sql or "security_events" not in sql:
            return
        with tenant.session() as db:
            commits.append(_sweep(db, tenant))
            db.commit()

    event.listen(engine, "after_cursor_execute", after_count)
    try:
        racing = _filtered(tenant, offset=True)
    finally:
        event.remove(engine, "after_cursor_execute", after_count)

    assert commits == [{"archived": 2, "deleted": 1, "purged": 0}]
    _assert_storage(
        tenant, own, ("fresh", "delayed", "outside"), ("archive-cursor", "archive-below")
    )
    _assert_storage(other_tenant, foreign, foreign, ())
    post = _filtered(tenant)
    assert (post["total"], _ids(post)) == (2, _keys(own, "fresh", "delayed"))
    assert _filtered(tenant, page=2)["total"] == 2
    assert _filtered(tenant, page=2)["items"] == []
    assert _filtered(other_tenant)["total"] == 5
    # Same HTTP response must describe one matching population. Count's statement
    # occurred before cleanup committed, so items must reflect that same snapshot.
    assert (racing["total"], len(racing["items"]), _ids(racing)) == (5, 5, expected)
