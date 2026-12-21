"""Tenant upload capacity, terminal failures and bounded event reads."""

CAPACITY = 128
ACTIVE = """SELECT id FROM ingestion_jobs WHERE organization_id=:org
AND stored_path IS NOT NULL AND status IN ('queued','running')
LIMIT 1 OFFSET :threshold"""
FAILED = """SELECT id, completed_at FROM ingestion_jobs WHERE organization_id=:org
AND stored_path IS NOT NULL AND status='failed'
ORDER BY completed_at DESC,id DESC LIMIT 100"""
EVENT_INDEX = "CREATE INDEX event_seek ON security_events (organization_id,event_time,id)"
BUDGET = "SET LOCAL statement_timeout = '2000ms'"


def full(run, org):
    return run(ACTIVE, {"org": org, "threshold": CAPACITY - 1}).fetchone() is not None


def retry_delay(attempt):
    return 10 * 2 ** min(attempt, 3)


def event_window(run, org, size, before=None):
    if not 1 <= size <= 100:
        raise ValueError("Invalid window")
    args = {"org": org, "amount": size + 1}
    sql = """SELECT event_time,id,event_type,host_id,severity FROM security_events
             WHERE organization_id=:org"""
    if before:
        args.update(stamp=before[0], key=before[1])
        sql += " AND (event_time,id)<(:stamp,:key)"
    rows = list(run(sql + " ORDER BY event_time DESC,id DESC LIMIT :amount", args))
    return {"items": [dict(row) for row in rows[:size]], "has_more": len(rows) > size}
