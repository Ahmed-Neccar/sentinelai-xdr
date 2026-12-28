"""Independent CR06 /event-search only: disposable PostgreSQL lifecycle races."""

import json
from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID, uuid4

from app.core.lifecycle import restore, sweep
from app.db.session import engine
from app.models import DataSource, SecurityEvent, User
from sqlalchemy import event, select, text

SEARCH = "/api/v1/event-search"
SAVED = "/api/v1/saved-searches"
CLOCK = datetime(2026, 3, 19, 9, 0, tzinfo=UTC)
SHIFT = timezone(timedelta(hours=-5))
WINDOW = CLOCK - timedelta(hours=1)
KEEP, ARCHIVE = 4, 12
KIND = "synthetic.search-review"
HOST = "fixture-Q%_/X"
QUERY = "q%_/x"


def _populate(org, secondary=False):
    """A new ledger; retention age and event-order position are unrelated."""
    primary, alternate = uuid4(), uuid4()
    ledger = {}

    def add(label, seconds, age=1, **overrides):
        ledger[label] = {
            "id": uuid4(), "organization_id": org.organization_id,
            "data_source_id": primary, "event_time": WINDOW + timedelta(seconds=seconds),
            "ingested_at": CLOCK - timedelta(days=age),
            "event_type": KIND, "host_id": HOST, "severity": "medium",
        } | overrides

    if secondary:
        add("foreign-tie-a", 20)
        add("foreign-tie-b", 20)
        add("foreign-literal-lookalike", 30, host_id="fixture-Qab/X")
    else:
        add("early", 0)
        add("archived-tie", 20, age=6)
        add("live-tie", 20)
        add("expired", 35, age=17)
        add("restorable", 50, age=16)
        add("tail", 59)
        add("before", -1)
        add("end-exclusive", 60)
        add("wildcard-lookalike", 21, host_id="fixture-Qabc/X")
        add("escape-lookalike", 22, host_id="fixture-Q%_X")
        add("wrong-kind", 23, event_type="synthetic.other")
        add("wrong-severity", 24, severity="low")
        add("other-source", 25, data_source_id=alternate)
    with org.session() as db:
        role = db.execute(text(
            "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user"
        )).one()
        assert tuple(role) == ("sentinel_runtime", False, False)
        assert db.scalar(text("SHOW transaction_isolation")) == "read committed"
        db.add_all([
            DataSource(id=primary, organization_id=org.organization_id,
                       name="independent-primary", source_type="file"),
            DataSource(id=alternate, organization_id=org.organization_id,
                       name="independent-alternate", source_type="file"),
        ])
        db.flush()
        db.add_all([SecurityEvent(**row) for row in reversed(list(ledger.values()))])
        db.commit()
    return ledger, primary


def _criteria(source, order="asc"):
    return {
        "version": "v1", "source": str(source), "type": KIND, "severity": "medium",
        "query": QUERY, "range": "fixed", "order": order,
        "start": WINDOW.astimezone(SHIFT).isoformat(),
        "end": (WINDOW + timedelta(seconds=60)).isoformat(),
    }


def _search_read(org, criteria, page=1, size=100, saved=None):
    started = datetime.now(UTC)
    path = SEARCH if saved is None else f"{SAVED}/{saved}/run"
    options = {"json": criteria} if saved is None else {}
    resp = org.client.post(path, headers=org.headers["auditor"],
                           params={"page": page, "size": size}, **options)
    finished = datetime.now(UTC)
    assert resp.status_code == 200
    body = resp.json()
    assert set(body) == {"criteria", "as_of", "page", "size", "total", "items"}
    assert (body["page"], body["size"]) == (page, size)
    as_of = datetime.fromisoformat(body["as_of"])
    assert as_of.utcoffset() == timedelta(0)
    assert started <= as_of <= finished
    for key, value in criteria.items():
        returned = body["criteria"][key]
        if key in ("start", "end"):
            assert datetime.fromisoformat(returned) == datetime.fromisoformat(value)
        else:
            assert returned == value
    return body


def _oracle(ledger, current, criteria, page, size):
    """Python membership + literal casefold substring, no SQL or response-derived rows."""
    selected = []
    for label in current:
        row = ledger[label]
        if any(row[field] != criteria[key] for field, key in (
            ("event_type", "type"), ("severity", "severity"), ("host_id", "host")
        ) if key in criteria):
            continue
        if "source" in criteria and str(row["data_source_id"]) != criteria["source"]:
            continue
        term = criteria.get("query", "").casefold()
        if term not in row["host_id"].casefold() and term not in row["event_type"].casefold():
            continue
        if not (datetime.fromisoformat(criteria["start"]) <= row["event_time"]
                < datetime.fromisoformat(criteria["end"])):
            continue
        selected.append(row)
    ordered = sorted(selected, key=lambda row: (row["event_time"], row["id"].int),
                     reverse=criteria["order"] == "desc")
    return len(ordered), ordered[(page - 1) * size:page * size]


def _assert_page(body, ledger, current, criteria, page, size):
    total, rows = _oracle(ledger, current, criteria, page, size)
    assert (body["total"], len(body["items"])) == (total, len(rows))
    assert [UUID(item["id"]) for item in body["items"]] == [row["id"] for row in rows]
    for item, row in zip(body["items"], rows, strict=True):
        assert set(item) == {"id", "event_time", "event_type", "host_id", "severity"}
        assert datetime.fromisoformat(item["event_time"]) == row["event_time"]
        assert (item["host_id"], item["event_type"], item["severity"]) == (
            row["host_id"], row["event_type"], row["severity"])


def _retire(org, reader=None):
    with org.session() as db:
        if reader is not None:
            assert (
                db.connection().connection.driver_connection
                is not reader.connection.driver_connection
            )
        outcome = sweep(lambda sql, args: db.execute(text(sql), args),
                        org.organization_id, CLOCK, KEEP, ARCHIVE, 100)
        db.commit()
    return outcome


def _bring_back(org, ledger, labels, reader):
    with org.session() as db:
        assert (
            db.connection().connection.driver_connection
            is not reader.connection.driver_connection
        )
        outcomes = [restore(lambda sql, args: db.execute(text(sql), args),
                            org.organization_id, ledger[label]["id"], CLOCK, KEEP, ARCHIVE)
                    for label in labels]
        db.commit()
    return outcomes


def _storage(org, ledger, live, archived):
    with org.session() as db:
        actual_live = db.execute(select(SecurityEvent.id, SecurityEvent.ingested_at)).all()
        actual_archived = db.execute(text("SELECT id,ingested_at FROM event_archive")).all()
    for actual, labels in ((actual_live, live), (actual_archived, archived)):
        assert {tuple(r) for r in actual} == {
            (ledger[label]["id"], ledger[label]["ingested_at"]) for label in labels
        }


def _during_search(org, criteria, change, *, page, size, saved=None):
    """Record actual SELECTs; commit via a separate tenant-scoped writer at the barrier."""
    reader_sql = []
    commit_log = []
    writing = False

    def after_statement(conn, _cursor, statement, *_args):
        nonlocal writing
        sql = statement.lower().lstrip()
        if writing or not sql.startswith("select") or "security_events" not in sql:
            return
        reader_sql.append(sql)
        if "count(" not in sql or commit_log:
            return
        writing = True
        try:
            commit_log.append(change(conn))
        finally:
            writing = False

    event.listen(engine, "after_cursor_execute", after_statement)
    try:
        result = _search_read(org, criteria, page, size, saved=saved)
    finally:
        event.remove(engine, "after_cursor_execute", after_statement)
    return result, commit_log, reader_sql


def _saved_fixture(org, criteria):
    """Seed only synthetic saved definition; the API calls below are read-only runs."""
    key = uuid4()
    with org.session() as db:
        owner = db.scalar(select(User.id).where(User.email == org.emails["auditor"]))
        assert owner is not None
        db.execute(text(
            "INSERT INTO saved_event_searches (id,organization_id,owner_id,name,criteria,shared) "
            "VALUES (:id,:org,:owner,:name,:criteria,false)"
        ), {"id": str(key), "org": str(org.organization_id), "owner": str(owner),
            "name": "independent-read-only", "criteria": json.dumps(criteria)})
        db.commit()
    return key


def test_ai05_event_search_order_literal_and_far_page(tenant, other_tenant):
    own, source = _populate(tenant)
    foreign, foreign_source = _populate(other_tenant, secondary=True)
    for order in ("asc", "desc"):
        criteria = _criteria(source, order)
        for page, size in ((1, 2), (2, 2), (3, 2), (4, 2), (1_000_000, 100)):
            _assert_page(_search_read(tenant, criteria, page, size),
                         own, set(own), criteria, page, size)
        without_source = {k: v for k, v in criteria.items() if k != "source"}
        _assert_page(_search_read(tenant, without_source), own, set(own),
                     without_source, 1, 100)
        cross = {**criteria, "source": str(foreign_source)}
        _assert_page(_search_read(tenant, cross), own, set(own), cross, 1, 100)
        other = _criteria(foreign_source, order)
        _assert_page(_search_read(other_tenant, other), foreign, set(foreign), other, 1, 100)
    absent = {**_criteria(source), "query": "synthetic%missing"}
    _assert_page(_search_read(tenant, absent, 1_000_000, 1),
                 own, set(own), absent, 1_000_000, 1)
    _storage(tenant, own, set(own), set())
    _storage(other_tenant, foreign, set(foreign), set())


def test_ai05_event_search_retention_commit_preserves_old_slice(tenant, other_tenant):
    own, source = _populate(tenant)
    foreign, foreign_source = _populate(other_tenant, secondary=True)
    criteria = _criteria(source, "asc")
    before = set(own)
    archived = {"archived-tie", "restorable"}
    after = before - archived - {"expired"}
    _assert_page(_search_read(tenant, criteria, 2, 3), own, before, criteria, 2, 3)
    racing, commits, sql = _during_search(
        tenant, criteria, lambda reader: _retire(tenant, reader), page=2, size=3)
    assert commits == [{"archived": 2, "deleted": 1, "purged": 0}]
    _storage(tenant, own, after, archived)
    _storage(other_tenant, foreign, set(foreign), set())
    fresh = _search_read(tenant, criteria, 2, 3)
    _assert_page(fresh, own, after, criteria, 2, 3)
    assert (fresh["total"], fresh["items"]) == (3, [])
    other = _criteria(foreign_source)
    _assert_page(_search_read(other_tenant, other), foreign, set(foreign), other, 1, 100)
    # Count and page must both reflect the population before the commit.
    _assert_page(racing, own, before, criteria, 2, 3)
    assert len(sql) == 1 and "count(" in sql[0] and "limit" in sql[0]


def test_ai05_saved_search_restore_cannot_fill_precommit_empty_page(tenant, other_tenant):
    own, source = _populate(tenant)
    foreign, foreign_source = _populate(other_tenant, secondary=True)
    archived = {"archived-tie", "restorable"}
    before = set(own) - archived - {"expired"}
    assert _retire(tenant) == {"archived": 2, "deleted": 1, "purged": 0}
    criteria = _criteria(source, "desc")
    key = _saved_fixture(tenant, criteria)
    old = _search_read(tenant, criteria, 2, 3, saved=key)
    _assert_page(old, own, before, criteria, 2, 3)
    assert (old["total"], old["items"]) == (3, [])
    racing, commits, sql = _during_search(
        tenant, criteria, lambda reader: _bring_back(tenant, own, sorted(archived), reader),
        page=2, size=3, saved=key)
    assert commits == [[True, True]]
    after = before | archived
    _storage(tenant, own, after, set())
    _storage(other_tenant, foreign, set(foreign), set())
    fresh = _search_read(tenant, criteria, 2, 3, saved=key)
    _assert_page(fresh, own, after, criteria, 2, 3)
    assert (fresh["total"], len(fresh["items"])) == (5, 2)
    _assert_page(_search_read(tenant, criteria, 2, 3), own, after, criteria, 2, 3)
    _assert_page(_search_read(tenant, criteria, 1_000_000, 3, saved=key),
                 own, after, criteria, 1_000_000, 3)
    other = _criteria(foreign_source)
    _assert_page(_search_read(other_tenant, other), foreign, set(foreign), other, 1, 100)
    denial = other_tenant.client.post(f"{SAVED}/{key}/run", headers=other_tenant.headers["auditor"])
    assert denial.status_code == 404
    _assert_page(racing, own, before, criteria, 2, 3)
    assert len(sql) == 1 and "count(" in sql[0] and "limit" in sql[0]
