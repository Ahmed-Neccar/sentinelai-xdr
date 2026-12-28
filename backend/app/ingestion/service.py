import os
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import set_organization_context
from app.detection.run import run_detection_for_job
from app.ingestion.container_events import ContainerRowError
from app.ingestion.parsers import ADAPTERS, RowError, load_records, validate_normalized_event
from app.models import DataSource, IngestionJob, SecurityEvent

INSERT_BATCH_ROWS = 500


def insert_events(db: Session, rows: list[dict]) -> int:
    """Insert event rows in one statement and return how many were new.

    A row whose dedup key already exists for the organization is skipped by the database
    (`ON CONFLICT DO NOTHING`), which also covers duplicates inside the batch itself. One
    statement per few hundred rows replaces a lookup and a savepoint for every row.
    """
    if not rows:
        return 0
    # The statement is built without values and the rows are passed as parameters, so
    # SQLAlchemy compiles it once and batches the rows itself ("insertmanyvalues").
    statement = (
        pg_insert(SecurityEvent)
        .on_conflict_do_nothing(
            index_elements=[SecurityEvent.organization_id, SecurityEvent.dedup_key]
        )
        .returning(SecurityEvent.id)
    )
    return len(db.connection().execute(statement, rows).all())


def safe_filename(name: str) -> str:
    base = Path(name).name
    if not base or base in {".", ".."}:
        return "upload.bin"
    return base.replace("\x00", "")[:200]


def valid_quarantine_samples(samples: object) -> bool:
    """Accept only the row/error shape produced by the import adapters."""
    return isinstance(samples, list) and len(samples) <= 50 and all(
        isinstance(sample, dict)
        and type(sample.get("row")) is int
        and sample["row"] > 0
        and isinstance(sample.get("error"), str)
        and bool(sample["error"].strip())
        for sample in samples
    )


def process_ingestion_job(
    job_id: str | UUID, organization_id: str | UUID | None = None, session_factory=None,
    *, retrying=False
) -> None:
    from app.db.session import SessionLocal
    from app.models import Organization

    factory = session_factory or SessionLocal
    db: Session = factory()
    try:
        if organization_id is None:
            organization = db.scalar(
                select(Organization).where(
                    Organization.slug == settings.default_organization_slug
                )
            )
            if organization is None:
                return
            organization_id = organization.id
        set_organization_context(db, UUID(str(organization_id)))
        if os.getenv("SENTINEL_LICENSE_PUBLIC_KEY"):
            from app.core.licensing import lock

            # Match the replay API's lock order: tenant license, then job row.
            lock(db, UUID(str(organization_id)))
        job = db.get(IngestionJob, UUID(str(job_id)), with_for_update=True)
        if job is None or job.status != "queued":
            return
        # Cleared in the same transaction as processing. A worker that dies
        # before commit leaves the due marker intact for reconciliation.
        job.dispatch_due_at = None
        if os.getenv("SENTINEL_LICENSE_PUBLIC_KEY"):
            from app.core.errors import AppError
            from app.core.licensing import require_ingestion

            try:
                require_ingestion(db, UUID(str(organization_id)))
            except AppError:
                job = db.get(IngestionJob, UUID(str(job_id)), with_for_update=True)
                if job is not None and job.status == "queued":
                    job.status = "failed"
                    job.error = "Active license and device capacity required"
                    job.completed_at = datetime.now(UTC)
                    db.commit()
                return
        job.status = "running"
        job.started_at = datetime.now(UTC)
        db.flush()
        if job.adapter not in ADAPTERS:
            job.status = "failed"
            job.error = "Unknown stored upload adapter"
            job.completed_at = datetime.now(UTC)
            job.stats = job.stats or {"accepted": 0, "quarantined": 0, "duplicates": 0}
            db.commit()
            return

        # A failed detector may have committed this job's normalized input.
        # Reconcile its retained counters with PostgreSQL before replaying;
        # a retry of the same job must never reinsert keyless rows.
        if not isinstance(job.stats, dict):
            # Preserve corrupt evidence for investigation; never silently reimport.
            job.status = "failed"
            job.error = "Invalid stored import metadata"
            job.completed_at = datetime.now(UTC)
            db.commit()
            return
        previous = job.stats
        stored_count = db.scalar(
            select(func.count()).select_from(SecurityEvent)
            .where(SecurityEvent.ingestion_job_id == job.id)
        ) or 0
        previous_accepted = previous.get("accepted", 0)
        samples = previous.get("quarantine_samples", [])
        if not valid_quarantine_samples(samples):
            job.status = "failed"
            job.error = "Invalid stored quarantine metadata"
            job.completed_at = datetime.now(UTC)
            db.commit()
            return
        # The marker also covers an input that committed zero accepted events.
        # Older detector-failed jobs with retained rows can be reconciled by count.
        resume_detection = previous.get("normalization_completed") is True or stored_count > 0
        prior_counters_valid = all(
            type(previous.get(key, 0)) is int and previous.get(key, 0) >= 0
            for key in ("accepted", "duplicates", "quarantined")
        )
        if not prior_counters_valid or previous_accepted != stored_count or (
            resume_detection and (
                not all(key in previous for key in ("accepted", "duplicates", "quarantined"))
                or not isinstance(samples, list)
                or len(samples) != min(previous.get("quarantined", 0), 50)
            )
        ):
            job.status = "failed"
            job.error = "Stored events do not match previous import counters"
            job.completed_at = datetime.now(UTC)
            db.commit()
            return

        accepted = duplicates = 0
        quarantined: list[dict] = []
        if resume_detection:
            accepted = stored_count
            duplicates = previous.get("duplicates", 0)
            quarantined_count = previous.get("quarantined", 0)
            quarantined = samples
        else:
            path = Path(job.stored_path or "")
            adapter = job.adapter
            normalizer = ADAPTERS[adapter]
            try:
                # A removed or inaccessible upload is a failed job, not a successful empty batch.
                content = path.read_bytes()
                records = load_records(
                    content, job.original_filename, adapter, settings.max_upload_rows
                )
            except (ValueError, OSError) as exc:
                job.status = "failed"
                job.error = "Stored upload unavailable" if isinstance(exc, OSError) else str(exc)
                job.completed_at = datetime.now(UTC)
                job.stats = {"accepted": 0, "quarantined": 0, "duplicates": 0}
                db.commit()
                return
            pending: list[dict] = []
            for index, raw in enumerate(records, start=1):
                if not isinstance(raw, dict):
                    quarantined.append({"row": index, "error": "Row is not an object"})
                    continue
                try:
                    normalized = validate_normalized_event(normalizer(raw, index), index)
                except RowError as exc:
                    quarantined.append({"row": exc.row_number, "error": exc.message})
                    continue
                except ContainerRowError as exc:
                    # Only explicitly classified adapter input errors are row-local.
                    quarantined.append({"row": index, "error": str(exc)})
                    continue
                pending.append(
                    {
                        "id": uuid4(),
                        "event_time": normalized["event_time"],
                        "data_source_id": job.data_source_id,
                        "ingestion_job_id": job.id,
                        "event_type": normalized["event_type"],
                        "src_ip": normalized.get("src_ip"),
                        "dst_ip": normalized.get("dst_ip"),
                        "src_port": normalized.get("src_port"),
                        "dst_port": normalized.get("dst_port"),
                        "host_id": normalized.get("host_id"),
                        "severity": normalized.get("severity") or "informational",
                        "attributes": normalized.get("attributes") or {},
                        "raw_payload": normalized.get("raw_payload") or {},
                        "schema_version": normalized.get("schema_version") or 1,
                        "dedup_key": normalized.get("dedup_key"),
                    }
                )
                if len(pending) >= INSERT_BATCH_ROWS:
                    inserted = insert_events(db, pending)
                    accepted += inserted
                    duplicates += len(pending) - inserted
                    pending = []
            inserted = insert_events(db, pending)
            accepted += inserted
            duplicates += len(pending) - inserted
            quarantined_count = len(quarantined)
        try:
            # A failed detector must not commit partial findings or poison the
            # outer transaction that owns the accepted event rows.
            with db.begin_nested():
                if resume_detection:
                    detections = run_detection_for_job(
                        db, job.id, include_previous_job_events=True
                    )
                else:
                    detections = run_detection_for_job(db, job.id)
        except Exception as exc:  # noqa: BLE001 — preserve accepted rows; retry detection only
            job.status = "failed"
            job.error = f"Detection processing failed: {exc.__class__.__name__}"
            job.completed_at = datetime.now(UTC)
            job.stats = {
                "accepted": accepted,
                "quarantined": quarantined_count,
                "duplicates": duplicates,
                "quarantine_samples": quarantined[:50],
                "normalization_completed": True,
            }
            db.commit()
            return
        if job.data_source_id:
            source = db.get(DataSource, job.data_source_id)
            if source:
                source.last_seen_at = datetime.now(UTC)
                source.last_error = (
                    None if not quarantined_count else f"{quarantined_count} rows quarantined"
                )
        job.status = "completed"
        job.completed_at = datetime.now(UTC)
        job.error = None
        job.stats = {
            "accepted": accepted,
            "quarantined": quarantined_count,
            "duplicates": duplicates,
            "detections_created": detections,
            "rule_evaluation": (job.stats or {}).get("rule_evaluation", []),
            **({"ml_shadow": job.stats["ml_shadow"]} if "ml_shadow" in (job.stats or {}) else {}),
            "quarantine_samples": quarantined[:50],
        }
        db.commit()
    except Exception:
        db.rollback()
        job = db.get(IngestionJob, UUID(str(job_id)), with_for_update=True)
        if job and job.status == "queued" and not retrying:
            job.dispatch_due_at = None
            job.status = "failed"
            job.error = "Job failed unexpectedly"
            job.completed_at = datetime.now(UTC)
            db.commit()
        raise
    finally:
        db.close()
