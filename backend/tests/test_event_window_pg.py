"""W038: API keyset order, boundary and count evidence on migrated PostgreSQL."""

from datetime import UTC, datetime, timedelta, timezone
from math import ceil
from uuid import UUID, uuid5

import pytest
from app.models import SecurityEvent
from sqlalchemy import func, insert, select

WINDOW = "/api/v1/event-window"
EVENTS = "/api/v1/events"
STAMP = datetime(2026, 12, 28, 5, 6, 7, 123456, tzinfo=UTC)
ZERO = UUID(int=0)
MAX_UUID = UUID(int=(1 << 128) - 1)


def _seed(owner, count):
    # Many identical timestamps, plus neighbors one microsecond apart.
    # UUIDs are deliberately unrelated to insertion sequence or timestamp.
    rows = [
        {
            "id": uuid5(owner.organization_id, f"w038-{i}"),
            "organization_id": owner.organization_id,
            "event_time": STAMP + timedelta(
                microseconds=1 if i < 9 else (-1 if i >= count - 9 else 0)
            ),
            "event_type": "net.conn",
            "host_id": f"w038-{i}",
            "severity": "informational",
        }
        for i in range(count)
    ]
    with owner.session() as db:
        db.execute(insert(SecurityEvent), rows[1::2] + rows[::2])
        db.commit()
    return rows


def _oracle(rows, before=None):
    # Compute the expected result from generated values, not the SQL under test.
    ordered = sorted(rows, key=lambda row: (row["event_time"], row["id"].int), reverse=True)
    if before is None:
        return ordered
    stamp, key = before
    return [row for row in ordered if (row["event_time"], row["id"].int) < (stamp, key.int)]


def _params(size, before):
    params = {} if size is None else {"size": size}
    if before is not None:
        params.update(before_time=before[0].isoformat(), before_id=str(before[1]))
    return params


def _window(owner, size=50, before=None):
    response = owner.client.get(
        WINDOW, headers=owner.headers["analyst"], params=_params(size, before)
    )
    assert response.status_code == 200, response.text
    return response.json()


def _ids(rows):
    return [str(row["id"]) for row in rows]


def _cursor(item):
    return datetime.fromisoformat(item["event_time"]), UUID(item["id"])


def _check_window(result, expected, size):
    # The keyset endpoint has a size+1 lookahead, NOT an offset-style total.
    assert set(result) == {"items", "has_more"}
    assert result["has_more"] is (len(expected) > size)
    assert _ids(result["items"]) == _ids(expected[:size])
    for actual, row in zip(result["items"], expected[:size], strict=True):
        assert datetime.fromisoformat(actual["event_time"]) == row["event_time"]
        for field in ("event_type", "host_id", "severity"):
            assert actual[field] == row[field]


def _count_control(owner, rows):
    """Offset count is the full tenant-visible total; never inferred from a window."""
    expected = _oracle(rows)
    with owner.session() as db:
        assert db.scalar(select(func.count()).select_from(SecurityEvent)) == len(expected)
    for page in range(1, ceil(len(expected) / 100) + 2):
        response = owner.client.get(
            EVENTS, headers=owner.headers["analyst"], params={"page": page, "page_size": 100}
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["total"] == len(expected)
        assert (body["page"], body["page_size"]) == (page, 100)
        assert _ids(body["items"]) == _ids(expected[(page - 1) * 100 : page * 100])


def _walk(owner, rows, size, before=None):
    expected = _oracle(rows, before)
    seen = []
    cursor = before
    for i in range(ceil(len(expected) / size)):
        result = _window(owner, size, cursor)
        _check_window(result, expected[i * size :], size)
        if i in (0, ceil(len(expected) / size) // 2, ceil(len(expected) / size) - 1):
            assert _window(owner, size, cursor) == result
        seen.extend(_ids(result["items"]))
        cursor = _cursor(result["items"][-1])
    assert seen == _ids(expected)
    assert len(set(seen)) == len(expected)
    _check_window(_window(owner, size, cursor), [], size)
    return seen


@pytest.mark.parametrize("size", [1, 17, 100])
def test_w038_full_keyset_walk(tenant, other_tenant, size):
    # 136 rows: 118 equal timestamps and an exact final page when size=17.
    own = _seed(tenant, 136)
    foreign = _seed(other_tenant, 34)
    own_ids = _walk(tenant, own, size)
    foreign_ids = _walk(other_tenant, foreign, size)
    assert set(own_ids).isdisjoint(foreign_ids)
    _count_control(tenant, own)
    _count_control(other_tenant, foreign)


def test_w038_cursor_boundaries_and_tenant_scope(tenant, other_tenant):
    _check_window(_window(tenant, None), [], 50)
    _count_control(tenant, [])
    own = _seed(tenant, 136)
    foreign = _seed(other_tenant, 34)
    ordered = _oracle(own)
    first = ordered[0]
    last = ordered[-1]
    plus_three = timezone(timedelta(hours=3))
    cursors = [
        (first["event_time"] + timedelta(seconds=1), ZERO),
        (first["event_time"], first["id"]),
        (STAMP, MAX_UUID),
        (STAMP, ZERO),
        (STAMP.astimezone(plus_three), MAX_UUID),
        (last["event_time"], last["id"]),
        (last["event_time"] - timedelta(microseconds=1), MAX_UUID),
        # The cursor is a lexicographic position, not an object lookup.
        (foreign[12]["event_time"], foreign[12]["id"]),
    ]
    for cursor in cursors:
        _check_window(_window(tenant, 17, cursor), _oracle(own, cursor), 17)
    assert _window(tenant, 17, cursors[2]) == _window(tenant, 17, cursors[4])
    _check_window(_window(tenant, None), ordered, 50)
    _check_window(_window(other_tenant, 17), _oracle(foreign), 17)
    assert tenant.client.get(WINDOW).status_code == 401
    _count_control(tenant, own)
    _count_control(other_tenant, foreign)


def test_w038_malformed_and_out_of_range_cursor(tenant):
    own = _seed(tenant, 20)
    valid = {"before_time": STAMP.isoformat(), "before_id": str(own[0]["id"])}
    cases = [
        ({"before_time": valid["before_time"]}, 400),
        ({"before_id": valid["before_id"]}, 400),
        ({**valid, "before_time": "not-a-time"}, 422),
        ({**valid, "before_time": STAMP.replace(tzinfo=None).isoformat()}, 422),
        ({**valid, "before_id": "not-a-uuid"}, 422),
        ({**valid, "size": 0}, 422),
        ({**valid, "size": -1}, 422),
        ({**valid, "size": 101}, 422),
        ({**valid, "size": "not-an-int"}, 422),
    ]
    for params, status in cases:
        response = tenant.client.get(WINDOW, headers=tenant.headers["analyst"], params=params)
        assert response.status_code == status, (params, response.text)
        if status == 400:
            assert response.json()["error"]["code"] == "invalid_cursor"
    _check_window(_window(tenant, 1), _oracle(own), 1)
    _check_window(_window(tenant, 100), _oracle(own), 100)
    _count_control(tenant, own)


def test_w038_newer_insert_between_pages(tenant, other_tenant):
    own = _seed(tenant, 136)
    foreign = _seed(other_tenant, 34)
    size = 17
    ordered = _oracle(own)
    first = _window(tenant, size)
    _check_window(first, ordered, size)
    cursor = _cursor(first["items"][-1])

    # A newer committed row is outside the exclusive continuation boundary.
    new = {
        **own[0],
        "id": uuid5(tenant.organization_id, "w038-newer"),
        "event_time": STAMP + timedelta(microseconds=2),
        "host_id": "w038-newer",
    }
    with tenant.session() as db:
        db.execute(insert(SecurityEvent), [new])
        db.commit()
    all_rows = [*own, new]
    following = _walk(tenant, all_rows, size, cursor)
    assert _ids(first["items"]) + following == _ids(ordered)
    _check_window(_window(tenant, size), _oracle(all_rows), size)
    _count_control(tenant, all_rows)
    _count_control(other_tenant, foreign)
