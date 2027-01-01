"""Caller owns the transaction. Preserve ingestion time across restores."""

from datetime import timedelta

FIELDS = (
    "id,organization_id,event_time,ingested_at,data_source_id,ingestion_job_id,"
    "event_type,src_ip,dst_ip,src_port,dst_port,host_id,severity,attributes,"
    "raw_payload,schema_version,dedup_key"
)

# SQL fragments below contain only fixed columns, lock clauses and generated bind names.
# All event and tenant values are passed separately as bound parameters.

def effective_event_retention(days, archive_days, cap):
    """Resolve a total retention cap without changing data or stored settings."""
    if any(type(n) is not int or not lo <= n <= 3650 for n, lo in ((days, 1), (archive_days, 0))):
        raise ValueError("Invalid retention policy")
    total = cap(days + archive_days)
    if total is None:
        return None
    if type(total) is not int or not 1 <= total <= days + archive_days:
        raise ValueError("Invalid effective retention cap")
    active = min(days, total)
    return active, total - active


def effective_upload_retention(days, cap):
    """Cap source-file lifetime independently; None disables cleanup."""
    if type(days) is not int or not 1 <= days <= 3650:
        raise ValueError("Stored upload_retention_days is outside the supported range")
    total = cap(days)
    if total is None:
        return None
    if type(total) is not int or not 1 <= total <= days:
        raise ValueError("Invalid effective retention cap")
    return total


def sweep(run, org, now, days, archive_days, batch, *, lock=True):
    if any(type(n) is not int or not lo <= n <= 3650 for n, lo in ((days, 1), (archive_days, 0))):
        raise ValueError("Invalid retention policy")
    args = dict(
        org=org,
        cutoff=now - timedelta(days=days),
        batch=batch,
        expiry=now - timedelta(days=days + archive_days),
    )
    suffix = " ORDER BY ingested_at,id LIMIT :batch" + (" FOR UPDATE" if lock else "")
    # Purge archives even when there are no live events.
    result = run(
        "DELETE FROM event_archive WHERE organization_id=:org AND id IN "  # noqa: S608
        "(SELECT id FROM event_archive WHERE organization_id=:org "
        "AND ingested_at<:expiry" + suffix + ")",
        args,
    )
    purged = result.rowcount
    ids = list(
        run(
            "SELECT id FROM security_events WHERE organization_id=:org "  # noqa: S608
            "AND ingested_at<:cutoff" + suffix,
            args,
        )
    )
    archived = deleted = 0
    if ids:
        keys = {f"k{i}": row[0] for i, row in enumerate(ids)}
        args.update(keys)
        scope = " WHERE organization_id=:org AND id IN (" + ",".join(":" + k for k in keys) + ")"
        if archive_days:
            archived = run(
                f"INSERT INTO event_archive ({FIELDS}) SELECT {FIELDS} "  # noqa: S608
                "FROM security_events" + scope + " AND ingested_at>=:expiry",
                args,
            ).rowcount
        deleted = run("DELETE FROM security_events" + scope, args).rowcount  # noqa: S608
        if deleted != len(ids):
            raise RuntimeError("Incomplete retention batch")
    return {"archived": archived, "deleted": deleted - archived, "purged": purged}


def restore(run, org, key, now, days, archive_days, *, lock=True):
    if not archive_days:
        return False
    args = dict(org=org, key=key, expiry=now - timedelta(days=days + archive_days))
    scope = " WHERE organization_id=:org AND id=:key AND ingested_at>=:expiry"
    if not list(
        run("SELECT id FROM event_archive" + scope + (" FOR UPDATE" if lock else ""), args)  # noqa: S608
    ):
        return False
    if (
        run(
            f"INSERT INTO security_events ({FIELDS}) SELECT {FIELDS} FROM event_archive" + scope,  # noqa: S608
            args,
        ).rowcount
        != 1
    ):
        raise RuntimeError("Incomplete restore")
    if run("DELETE FROM event_archive" + scope, args).rowcount != 1:  # noqa: S608
        raise RuntimeError("Incomplete archive removal")
    return True
