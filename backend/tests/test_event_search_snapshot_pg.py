"""CR-06 residual: one /event-search response must count its own matching slice."""

from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid5

import pytest
from app.db.session import engine
from app.models import DataSource, SecurityEvent
from sqlalchemy import event, insert, select

PATH = "/api/v1/event-search"
STAMP = datetime(2026, 12, 28, 12, tzinfo=UTC)
END = STAMP + timedelta(minutes=1)
HOST = "lab%_node"
KIND = "cr06.search"
OFFSET = timezone(timedelta(hours=3))


def _row(owner, source, label, **overrides):
    return {
        "id": uuid5(owner.organization_id, "cr06-search-" + label),
        "organization_id": owner.organization_id,
        "data_source_id": source,
        "event_time": STAMP,
        "host_id": HOST,
        "event_type": KIND,
        "severity": "high",
        **overrides,
    }


def _seed(owner, count):
    source = uuid5(owner.organization_id, "cr06-search-source")
    alternate = uuid5(owner.organization_id, "cr06-search-alternate")
    matches = [_row(owner, source, f"match-{i}") for i in range(count)]
    excluded = [
        _row(owner, source, "host", host_id="labXXnode"),
        _row(owner, source, "type", event_type="cr06.other"),
        _row(owner, source, "severity", severity="low"),
        _row(owner, alternate, "source"),
        _row(owner, source, "end", event_time=END),
        _row(owner, source, "before", event_time=STAMP - timedelta(microseconds=1)),
    ]
    with owner.session() as db:
        for key, name in ((source, "search-main"), (alternate, "search-alternate")):
            db.add(DataSource(
                id=key, organization_id=owner.organization_id, name=name, source_type="file",
            ))
        db.flush()
        db.execute(insert(SecurityEvent), list(reversed(matches + excluded)))
        db.commit()
    return source, matches, excluded


def _criteria(source, order="desc", offset=False):
    zone = OFFSET if offset else UTC
    return {
        "version": "v1", "host": HOST, "type": KIND, "severity": "high",
        "source": str(source), "query": "LAB%_NODE", "range": "fixed",
        "start": STAMP.astimezone(zone).isoformat(), "end": END.astimezone(zone).isoformat(),
        "order": order,
    }


def _read(owner, criteria, page=1, size=20):
    response = owner.client.post(
        PATH, headers=owner.headers["analyst"], params={"page": page, "size": size},
        json=criteria,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body) == {"total", "items", "page", "size", "criteria", "as_of"}
    assert body["criteria"]["version"] == "v1"
    assert (body["page"], body["size"]) == (page, size)
    assert datetime.fromisoformat(body["as_of"]).tzinfo is not None
    return body


def _expected(rows, order, page, size):
    # Independent Python ordering, including equal timestamps.
    ordered = sorted(
        rows, key=lambda row: (row["event_time"], row["id"].int), reverse=order == "desc",
    )
    return ordered[(page - 1) * size : page * size]


def _check(body, rows, order, page, size):
    expected = _expected(rows, order, page, size)
    assert (body["total"], len(body["items"])) == (len(rows), len(expected))
    assert [item["id"] for item in body["items"]] == [str(row["id"]) for row in expected]
    for item, row in zip(body["items"], expected, strict=True):
        assert set(item) == {"id", "event_time", "event_type", "host_id", "severity"}
        assert datetime.fromisoformat(item["event_time"]) == row["event_time"]
        for key in ("event_type", "host_id", "severity"):
            assert item[key] == row[key]


def test_search_filters_orders_and_empty_pages(tenant, other_tenant):
    source, own, excluded = _seed(tenant, 3)
    other_source, foreign, _ = _seed(other_tenant, 2)
    for order in ("asc", "desc"):
        for page in (1, 2, 3):
            criteria = _criteria(source, order, offset=page == 2)
            _check(_read(tenant, criteria, page, 2), own, order, page, 2)
    # Escaped literal substring, no exact host; the wildcard lookalike is excluded.
    literal = _criteria(source)
    del literal["host"]
    _check(_read(tenant, literal), own, "desc", 1, 20)
    # Remove the source restriction: only own rows plus the own alternate source.
    no_source = _criteria(source)
    del no_source["source"]
    _check(_read(tenant, no_source), own + [excluded[3]], "desc", 1, 20)
    _check(_read(other_tenant, _criteria(other_source)), foreign, "desc", 1, 20)
    _check(_read(tenant, _criteria(other_source)), [], "desc", 1, 20)
    _check(_read(tenant, {**_criteria(source), "query": "absent"}), [], "desc", 1, 20)


@pytest.mark.parametrize(("initial", "page", "size"), [(2, 1, 20), (2, 2, 2), (0, 1, 20)])
def test_search_count_and_items_during_commit(tenant, other_tenant, initial, page, size):
    source, own, _ = _seed(tenant, initial)
    other_source, foreign, _ = _seed(other_tenant, 2)
    criteria = _criteria(source, offset=True)
    _check(_read(tenant, criteria, page, size), own, "desc", page, size)
    new = _row(tenant, source, "commit", event_time=STAMP + timedelta(seconds=2))
    commits = []

    def after_count(_conn, _cursor, statement, *_args):
        sql = statement.lower()
        if commits or "count(" not in sql or "security_events" not in sql:
            return
        # A real second connection commits a matching row after the count-containing
        # statement executes and before any next page statement may execute.
        with tenant.session() as db:
            db.execute(insert(SecurityEvent), [new])
            db.commit()
        commits.append(new["id"])

    event.listen(engine, "after_cursor_execute", after_count)
    try:
        racing = _read(tenant, criteria, page, size)
    finally:
        event.remove(engine, "after_cursor_execute", after_count)

    assert commits == [new["id"]]
    with tenant.session() as db:
        assert db.scalar(select(SecurityEvent.id).where(SecurityEvent.id == new["id"])) == new["id"]
    _check(_read(tenant, criteria, page, size), own + [new], "desc", page, size)
    _check(_read(other_tenant, _criteria(other_source)), foreign, "desc", 1, 20)
    # A later request may see the commit; this single response must not mix snapshots.
    _check(racing, own, "desc", page, size)
