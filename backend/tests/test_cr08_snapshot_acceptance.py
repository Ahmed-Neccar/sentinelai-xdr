"""CR-08 independent analytics evidence, only repository disposable PG/ASGI fixtures."""

import csv
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from io import StringIO
from uuid import uuid4

from app.db.session import engine
from app.models import Case, Detection, IngestionJob, SecurityEvent
from sqlalchemy import event, func, select, text, update

STAMP = datetime(2026, 2, 14, 8, 0, tzinfo=UTC)
DASH = "/api/v1/dashboard/summary"
REPORT = "/api/v1/reports/summary"


def _runtime(org):
    with org.session() as db:
        role = db.execute(text(
            "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles "
            "WHERE rolname=current_user"
        )).one()
        assert tuple(role) == ("sentinel_runtime", False, False)
        assert db.scalar(text("SHOW transaction_isolation")) == "read committed"


def _stamp(value):
    return datetime.fromisoformat(value) if value is not None else None


def _get(org, path):
    result = org.client.get(path, headers=org.headers["auditor"])
    assert result.status_code == 200
    return result


def _seed(org, tag, jobs, events, severities, states):
    # Independent in-memory fixture ledger, not derived from the product query.
    ledger = {"jobs": [], "events": [], "severities": list(severities), "cases": list(states)}
    with org.session() as db:
        for i, (status, minute) in enumerate(jobs):
            job_id = uuid4()
            created = STAMP + timedelta(minutes=minute)
            filename = f"{tag}-fixture-{i}.json"
            db.add(IngestionJob(id=job_id, status=status, created_at=created,
                                original_filename=filename))
            ledger["jobs"].append((job_id, status, created, filename))
        for i, (event_min, receipt_min) in enumerate(events):
            happened = STAMP + timedelta(minutes=event_min)
            received = STAMP + timedelta(minutes=receipt_min)
            db.add(SecurityEvent(event_time=happened, ingested_at=received,
                                 event_type="fixture.snapshot", dedup_key=f"{tag}-{i}"))
            ledger["events"].append((happened, received))
        for i, severity in enumerate(severities):
            db.add(Detection(fingerprint=f"{tag}-{i}", detector_kind="rule",
                             severity=severity, title="Synthetic snapshot receipt"))
        db.add_all([Case(title=f"{tag} synthetic {i}", status=state)
                    for i, state in enumerate(states)])
        db.commit()
    return ledger


def _oracle(ledger):
    jobs = sorted(ledger["jobs"], key=lambda row: (row[2], row[0]), reverse=True)
    waiting = [row[2] for row in jobs if row[1] == "queued"]
    latest = max(ledger["events"], default=(None, None))
    return {
        "event_count": len(ledger["events"]),
        "detection_count": len(ledger["severities"]),
        "open_cases": sum(state in ("new", "investigating") for state in ledger["cases"]),
        "severity_distribution": dict(Counter(ledger["severities"])),
        "ingestion": {
            "queued": len(waiting),
            "oldest_queued_at": min(waiting, default=None),
            "latest_event_at": latest[0],
            "latest_ingested_at": latest[1],
        },
        "recent_jobs": [(str(j[0]), j[1], j[2], j[3]) for j in jobs[:8]],
    }


def _assert_summary(data, ledger):
    expected = _oracle(ledger)
    for name in ("event_count", "detection_count", "open_cases", "severity_distribution"):
        assert data[name] == expected[name], name
    ingestion = data["ingestion"]
    assert ingestion["queued"] == expected["ingestion"]["queued"]
    for name in ("oldest_queued_at", "latest_event_at", "latest_ingested_at"):
        assert _stamp(ingestion[name]) == expected["ingestion"][name], name
    rows = [(j["id"], j["status"], _stamp(j["created_at"]), j["filename"])
            for j in data["recent_jobs"]]
    assert rows == expected["recent_jobs"]
    assert len({row[0] for row in rows}) == len(rows)
    assert _stamp(data["generated_at"]).utcoffset() == timedelta(0)


@contextmanager
def _observe(after_first=None):
    """Observe actual DBAPI executions; never override auth or query results."""
    queries = []

    def recorded(conn, cursor, statement, parameters, context, executemany):
        sql = statement.lower().lstrip()
        if not sql.startswith("select") or not any(
            table in sql for table in ("security_events", "ingestion_jobs", "detections", "cases")
        ):
            return
        compiled = context.compiled.statement.compile(dialect=conn.dialect)
        queries.append((conn.dialect.name, str(compiled).lower()))
        if len(queries) == 1 and after_first:
            # SQL has executed but the ASGI reader has not consumed the result.
            # Change commits in a separate real DB transaction, not a fake read.
            after_first()

    event.listen(engine, "after_cursor_execute", recorded)
    try:
        yield queries
    finally:
        event.remove(engine, "after_cursor_execute", recorded)


def _assert_one(queries):
    assert len(queries) == 1
    dialect, sql = queries[0]
    assert dialect == "postgresql"
    assert "statement_timestamp()" in sql
    assert all(
        table in sql for table in ("security_events", "ingestion_jobs", "detections", "cases")
    )


def _clock(org):
    with org.session() as db:
        return db.scalar(select(func.clock_timestamp()))


def test_cr08_json_csv_two_tenant_ledger(tenant, other_tenant):
    _runtime(tenant)
    _runtime(other_tenant)
    a = _seed(
        tenant, "a", [("queued", 0), ("queued", 4)] + [("completed", i) for i in range(3, 12)],
        [(3, 5), (8, 9), (8, 11), (2, 50)], ["high", "high", "low", "medium"],
        ["new", "investigating", "resolved"],
    )
    empty = {"jobs": [], "events": [], "severities": [], "cases": []}
    _assert_summary(_get(other_tenant, DASH).json(), empty)
    b = _seed(other_tenant, "b", [("failed", 60)], [(51, 52)], ["critical"], ["resolved"])
    for org, ledger in ((tenant, a), (other_tenant, b)):
        lower = _clock(org)
        with _observe() as statements:
            body = _get(org, DASH).json()
        upper = _clock(org)
        _assert_summary(body, ledger)
        assert lower <= _stamp(body["generated_at"]) <= upper
        _assert_one(statements)
        with _observe() as statements:
            report = _get(org, REPORT).json()
        _assert_summary(report, ledger)
        _assert_one(statements)
        # Cross-check both API summaries with independent SQL counts in this
        # fixture tenant, outside the one-statement observation scope.
        with org.session() as db:
            counts = {
                "event_count": db.scalar(select(func.count()).select_from(SecurityEvent)),
                "detection_count": db.scalar(select(func.count()).select_from(Detection)),
                "open_cases": db.scalar(select(func.count()).select_from(Case).where(
                    Case.status.in_(("new", "investigating"))
                )),
            }
            queued = db.scalar(select(func.count()).select_from(IngestionJob).where(
                IngestionJob.status == "queued"
            ))
        for summary in (body, report):
            assert {key: summary[key] for key in counts} == counts
            assert summary["ingestion"]["queued"] == queued
        with _observe() as statements:
            exported = _get(org, REPORT + "?format=csv")
        _assert_one(statements)
        assert exported.headers["content-type"].startswith("text/csv")
        rows = list(csv.reader(StringIO(exported.text)))
        expect = _oracle(ledger)
        assert rows == [
            ["metric", "value"],
            ["event_count", str(expect["event_count"])],
            ["detection_count", str(expect["detection_count"])],
            ["open_cases", str(expect["open_cases"])],
        ]


def test_cr08_committed_change_between_reader_statements(tenant, other_tenant):
    _runtime(tenant)
    _runtime(other_tenant)
    ledger = _seed(tenant, "race", [("queued", 1), ("completed", 0)],
                   [(0, 2)], ["low", "high"], ["new"])
    foreign = _seed(other_tenant, "foreign", [("queued", 70)], [(70, 71)],
                    ["critical", "critical"], ["investigating", "new"])
    job_id, _, created, filename = ledger["jobs"][0]
    boundary = []

    def commit_change():
        with tenant.session() as writer:
            boundary.append(writer.scalar(select(func.clock_timestamp())))
            result = writer.execute(update(IngestionJob).where(IngestionJob.id == job_id)
                                    .values(status="completed"))
            assert result.rowcount == 1
            writer.add(SecurityEvent(event_time=STAMP + timedelta(minutes=3),
                                     ingested_at=STAMP + timedelta(minutes=4),
                                     event_type="fixture.snapshot", dedup_key="race-new",
                                     ingestion_job_id=job_id))
            writer.commit()

    lower = _clock(tenant)
    with _observe(commit_change) as statements:
        original = _get(tenant, DASH).json()
    assert len(boundary) == 1
    _assert_summary(original, ledger)
    _assert_one(statements)
    assert lower <= _stamp(original["generated_at"]) <= boundary[0]
    ledger["jobs"][0] = (job_id, "completed", created, filename)
    ledger["events"].append((STAMP + timedelta(minutes=3), STAMP + timedelta(minutes=4)))
    _assert_summary(_get(tenant, DASH).json(), ledger)
    _assert_summary(_get(other_tenant, DASH).json(), foreign)
