"""Durable, tenant-scoped dispatch for accepted file uploads.

The job row is the dispatch record. A claim is committed before any publish;
the worker's queued-row lock remains the exactly-once processing guard.
Neither a publish response nor a retry is proof that events were processed.
"""

import asyncio
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select

from app.audit.service import write_audit
from app.core.scale import retry_delay
from app.db.session import SessionLocal, set_organization_context
from app.models import IngestionJob, Organization
from app.workers.dispatch import enqueue_ingestion

MAX_ATTEMPTS = 4
CLAIM_SECONDS = 60
PUBLISHED_SECONDS = 300
SWEEP_SECONDS = 15
BATCH_SIZE = 32
EXHAUSTED = "Upload dispatch retry limit reached"
Sender = Callable[[UUID, UUID], None]
logger = logging.getLogger(__name__)


def dispatch_upload(
    job_id: UUID,
    organization_id: UUID,
    *,
    send: Sender | None = None,
    now: datetime | None = None,
) -> str:
    """Claim one due job, publish outside the lock, and retain its recovery marker."""
    stamp = now if now is not None else datetime.now(UTC)
    claim_until = stamp + timedelta(seconds=CLAIM_SECONDS)
    with SessionLocal() as db:
        set_organization_context(db, organization_id)
        job = db.scalar(
            select(IngestionJob)
            .where(
                IngestionJob.organization_id == organization_id,
                IngestionJob.id == job_id,
                IngestionJob.status == "queued",
                IngestionJob.stored_path.is_not(None),
                IngestionJob.dispatch_due_at <= stamp,
            )
            .with_for_update(skip_locked=True)
        )
        if job is None:
            return "skipped"
        if job.dispatch_attempts >= MAX_ATTEMPTS:
            job.status = "failed"
            job.error = EXHAUSTED
            job.completed_at = stamp
            job.dispatch_due_at = None
            write_audit(
                db,
                actor_id=None,
                action="ingest.dispatch_exhausted",
                target_type="ingestion_job",
                target_id=str(job.id),
                details={"attempts": job.dispatch_attempts},
            )
            db.commit()
            return "failed"
        job.dispatch_attempts += 1
        attempt = job.dispatch_attempts
        job.dispatch_due_at = claim_until
        db.commit()

    # Do not hold a DB row lock across the producer or an inline worker.
    try:
        (send or enqueue_ingestion)(job_id, organization_id)
        published = True
    except Exception:  # noqa: BLE001 - record safe retry, not raw broker errors
        published = False
    delay = PUBLISHED_SECONDS if published else retry_delay(attempt - 1)
    next_due = (now if now is not None else datetime.now(UTC)) + timedelta(seconds=delay)

    with SessionLocal() as db:
        set_organization_context(db, organization_id)
        job = db.scalar(
            select(IngestionJob)
            .where(
                IngestionJob.organization_id == organization_id,
                IngestionJob.id == job_id,
                IngestionJob.dispatch_attempts == attempt,
                IngestionJob.dispatch_due_at == claim_until,
            )
            .with_for_update(skip_locked=True)
        )
        # A worker may hold the row lock, or a newer claim may have superseded us.
        # Leave its transaction/lease intact. If it rolls back, the lease is recoverable.
        if job is not None:
            job.dispatch_due_at = next_due if job.status == "queued" else None
            db.commit()
    return "published" if published else "retry"


def kick_upload_dispatch(job_id: UUID, organization_id: UUID, *, send: Sender) -> None:
    """Best effort after the acceptance transaction. Durable recovery is independent."""
    try:
        dispatch_upload(job_id, organization_id, send=send)
    except Exception:  # noqa: BLE001 - DB/producer outage must not retract acceptance
        logger.warning("Accepted upload dispatch deferred to reconciliation")


def reconcile_upload_dispatch(
    organization_id: UUID | None = None,
    *,
    send: Sender | None = None,
    now: datetime | None = None,
) -> dict[str, int]:
    """Bounded due-job scan, one RLS-scoped session at a time."""
    stamp = now if now is not None else datetime.now(UTC)
    if organization_id is None:
        with SessionLocal() as db:
            organizations = list(
                db.scalars(select(Organization.id).where(Organization.is_active.is_(True)))
            )
    else:
        organizations = [organization_id]
    totals = {"published": 0, "retry": 0, "failed": 0, "skipped": 0, "errors": 0}
    for org_id in organizations:
        try:
            with SessionLocal() as db:
                set_organization_context(db, org_id)
                ids = list(
                    db.scalars(
                        select(IngestionJob.id)
                        .where(
                            IngestionJob.organization_id == org_id,
                            IngestionJob.status == "queued",
                            IngestionJob.stored_path.is_not(None),
                            IngestionJob.dispatch_due_at <= stamp,
                        )
                        .order_by(IngestionJob.dispatch_due_at, IngestionJob.id)
                        .limit(BATCH_SIZE)
                    )
                )
            for job_id in ids:
                result = dispatch_upload(job_id, org_id, send=send, now=now)
                totals[result] += 1
        except Exception:  # noqa: BLE001 - another tenant still needs reconciliation
            totals["errors"] += 1
            logger.warning("Upload dispatch reconciliation deferred for an organization")
    return totals


async def run_thread_reconciler() -> None:
    """The development thread runner has no Celery beat; reuse the same DB claims."""
    while True:
        try:
            await asyncio.to_thread(reconcile_upload_dispatch)
        except Exception:  # noqa: BLE001 - retry a failed catalog scan on the next tick
            logger.warning("Upload dispatch reconciliation deferred")
        await asyncio.sleep(SWEEP_SECONDS)
