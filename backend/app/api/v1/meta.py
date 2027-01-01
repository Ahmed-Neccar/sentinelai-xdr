import csv
import io
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text, true
from sqlalchemy.exc import IntegrityError

from app.api.deps import DbDep, client_ip, require_roles
from app.audit.service import write_audit
from app.core.config import settings
from app.core.errors import AppError
from app.core.licensing import effective_plan_retention, require_plan_retention
from app.core.lifecycle import effective_event_retention, effective_upload_retention
from app.core.permissions import ADMIN, ANALYST, AUDITOR, MANAGE_SETTINGS, READ_AUDIT, READ_EVENTS
from app.models import (
    AuditLog,
    Case,
    Detection,
    IngestionJob,
    ModelEvaluation,
    ModelVersion,
    SecurityEvent,
    SystemSetting,
)
from app.schemas.common import Page, TokenUser

router = APIRouter(tags=["meta"])
Reader = Annotated[TokenUser, Depends(require_roles(*READ_EVENTS))]
Auditor = Annotated[TokenUser, Depends(require_roles(*READ_AUDIT))]
Admin = Annotated[TokenUser, Depends(require_roles(*MANAGE_SETTINGS))]


def csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@")):
        return f"'{text}"
    return text


class SettingsPatch(BaseModel):
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    upload_retention_days: int | None = Field(default=None, ge=1, le=3650)
    archive_days: int | None = Field(default=None, ge=0, le=3650, strict=True)


@router.get("/dashboard/summary")
def dashboard(db: DbDep, _: Reader) -> dict:
    # Under READ COMMITTED, separate statements can see different ingest commits.
    # Use one statement for the entire summary. generated_at is its start
    # time, not the newest event, receipt or HTTP response time.
    totals = select(
        select(func.count()).select_from(SecurityEvent).scalar_subquery().label("events"),
        select(func.count())
        .select_from(Case)
        .where(Case.status.in_(("new", "investigating")))
        .scalar_subquery()
        .label("open_cases"),
    ).subquery()
    newest = (
        select(SecurityEvent.event_time, SecurityEvent.ingested_at)
        .order_by(SecurityEvent.event_time.desc(), SecurityEvent.ingested_at.desc())
        .limit(1)
        .subquery()
    )
    buckets = (
        select(Detection.severity, func.count().label("amount"))
        .group_by(Detection.severity)
        .subquery()
    )
    queue = (
        select(func.count().label("queued"), func.min(IngestionJob.created_at).label("oldest"))
        .where(IngestionJob.status == "queued")
        .subquery()
    )
    recent = (
        select(
            IngestionJob.id.label("job_id"),
            IngestionJob.status.label("job_status"),
            IngestionJob.original_filename.label("filename"),
            IngestionJob.created_at.label("job_created_at"),
        )
        .order_by(IngestionJob.created_at.desc(), IngestionJob.id.desc())
        .limit(8)
        .subquery()
    )
    # Both aggregates always yield one row. Preserve empty feeds and join
    # only the bounded job page to the grouped severities, never raw events.
    rows = db.execute(
        select(
            totals, newest, buckets, queue, recent, func.statement_timestamp().label("snapshot_at")
        )
        .select_from(
            totals.join(queue, true())
            .outerjoin(newest, true())
            .outerjoin(buckets, true())
            .outerjoin(recent, true())
        )
        .order_by(recent.c.job_created_at.desc(), recent.c.job_id.desc())
    ).all()
    snapshot = rows[0]
    # Each severity and job can repeat across the other dimension.
    distribution = {row.severity: row.amount for row in rows if row.severity is not None}
    jobs = {row.job_id: row for row in rows if row.job_id is not None}
    return {
        "generated_at": snapshot.snapshot_at.astimezone(UTC),
        "event_count": snapshot.events,
        "ingestion": {
            "queued": snapshot.queued,
            "oldest_queued_at": snapshot.oldest,
            "latest_event_at": snapshot.event_time,
            "latest_ingested_at": snapshot.ingested_at,
        },
        "detection_count": sum(distribution.values()),
        "open_cases": snapshot.open_cases,
        "severity_distribution": distribution,
        "recent_jobs": [
            {
                "id": j.job_id,
                "status": j.job_status,
                "filename": j.filename,
                "created_at": j.job_created_at,
            }
            for j in jobs.values()
        ],
        "disclaimer": (
            "Figures are computed from persisted lab data. They are not live sensor health "
            "from production networks."
        ),
    }


@router.get("/system/health")
def system_health(db: DbDep, _: Reader) -> dict:
    from app.notifications.health import health_snapshot

    return health_snapshot(db)


@router.get("/reports/summary")
def report(db: DbDep, _: Reader, format: str = "json"):
    summary = dashboard(db, _)
    summary["limitations"] = [
        "Synthetic demo data must not be treated as a real incident corpus.",
        "Rule hits are not confirmed attacks.",
        "ML scores are experimental investigation signals.",
    ]
    if format != "csv":
        return summary
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["metric", "value"])
    writer.writerow([csv_cell("event_count"), csv_cell(summary["event_count"])])
    writer.writerow([csv_cell("detection_count"), csv_cell(summary["detection_count"])])
    writer.writerow([csv_cell("open_cases"), csv_cell(summary["open_cases"])])
    return PlainTextResponse(buf.getvalue(), media_type="text/csv")


@router.get("/models")
def models(db: DbDep, _: Reader) -> list[dict]:
    rows = db.scalars(select(ModelVersion).order_by(ModelVersion.created_at.desc())).all()
    if not rows:
        return [
            {
                "id": None,
                "name": "isolation_forest",
                "status": "unavailable",
                "notes": (
                    "Optional ML scoring is unavailable because no trained model artifact "
                    "is recorded."
                ),
            }
        ]
    return [
        {
            "id": m.id,
            "name": m.name,
            "version": m.version,
            "algorithm": m.algorithm,
            "preprocessing_version": m.preprocessing_version,
            "dataset_version": m.dataset_version,
            "created_at": m.created_at,
            "notes": m.notes,
        }
        for m in rows
    ]


@router.get("/models/{model_id}")
def model_detail(model_id: UUID, db: DbDep, _: Reader) -> dict:
    row = db.get(ModelVersion, model_id)
    if row is None:
        raise AppError(404, "not_found", "Model version not found")
    return {
        "id": row.id,
        "name": row.name,
        "version": row.version,
        "algorithm": row.algorithm,
        "preprocessing_version": row.preprocessing_version,
        "dataset_version": row.dataset_version,
        "created_at": row.created_at,
        "notes": row.notes,
    }


@router.get("/models/{model_id}/evaluation")
def model_eval(model_id: UUID, db: DbDep, _: Reader) -> dict:
    if db.get(ModelVersion, model_id) is None:
        raise AppError(404, "not_found", "Model version not found")
    row = db.scalars(
        select(ModelEvaluation)
        .where(ModelEvaluation.model_version_id == model_id)
        .order_by(ModelEvaluation.evaluated_at.desc())
    ).first()
    if row is None:
        return {
            "status": "unavailable",
            "metrics": None,
            "limitations": "No evaluation has been recorded for this lab yet.",
        }
    return {
        "status": "recorded",
        "metrics": row.metrics,
        "baseline_comparison": row.baseline_comparison,
        "limitations": row.limitations,
        "evaluated_at": row.evaluated_at,
    }


@router.get("/audit-logs")
def audit_logs(
    db: DbDep, _: Auditor, page: Annotated[int, Query(ge=1)] = 1, page_size: int = 20
) -> Page[dict]:
    page_size = min(max(page_size, 1), 100)
    total = db.scalar(select(func.count()).select_from(AuditLog)) or 0
    rows = db.scalars(
        select(AuditLog)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    items = [
        {
            "id": a.id,
            "actor_id": a.actor_id,
            "action": a.action,
            "target_type": a.target_type,
            "target_id": a.target_id,
            "ip_address": a.ip_address,
            "details": a.details,
            "created_at": a.created_at,
        }
        for a in rows
    ]
    return Page(items=items, page=page, page_size=page_size, total=total)


@router.get("/audit-logs/integrity")
def audit_integrity(db: DbDep, _: Auditor) -> dict:
    """Check the organization's audit chain.

    Every row carries a hash over its own fields and the previous row's hash. A row edited
    after the fact, or a row removed from the middle, no longer matches. The oldest remaining
    row is taken as the start, because retention removes old history. Removing the newest
    rows cannot be seen from the database alone: compare `head_hash` with a copy kept outside
    (the export includes it).
    """
    rows = db.execute(
        text(
            """
            SELECT seq, prev_hash, row_hash,
                   audit_row_hash(prev_hash, id, actor_id, action, target_type, target_id,
                                  ip_address, details, created_at) AS expected,
                   lag(row_hash) OVER (ORDER BY seq) AS before
            FROM audit_logs ORDER BY seq
            """
        )
    ).all()
    broken: list[int] = []
    for index, row in enumerate(rows):
        links = index == 0 or row.prev_hash == row.before
        if row.row_hash != row.expected or not links:
            broken.append(row.seq)
    return {
        "ok": not broken,
        "checked": len(rows),
        "first_seq": rows[0].seq if rows else None,
        "last_seq": rows[-1].seq if rows else None,
        "head_hash": rows[-1].row_hash if rows else None,
        "broken_at": broken[:20],
    }


@router.get("/audit-logs/export")
def audit_export(
    db: DbDep, actor: Auditor, request: Request, after_seq: int = 0, limit: int = 1000
) -> dict:
    """Audit rows in chain order for a SIEM collector: call again with `next_seq` to continue."""
    limit = min(max(limit, 1), 5000)
    rows = db.scalars(
        select(AuditLog).where(AuditLog.seq > after_seq).order_by(AuditLog.seq).limit(limit)
    ).all()
    # Reading the whole audit trail is itself worth recording (who took a copy, from where).
    write_audit(
        db,
        actor_id=actor.id,
        action="audit.exported",
        target_type="audit_log",
        ip_address=client_ip(request),
        details={"after_seq": after_seq, "rows": len(rows)},
    )
    db.commit()
    return {
        "items": [
            {
                "seq": a.seq,
                "id": a.id,
                "time": a.created_at,
                "actor_id": a.actor_id,
                "action": a.action,
                "target_type": a.target_type,
                "target_id": a.target_id,
                "ip_address": a.ip_address,
                "details": a.details,
                "prev_hash": a.prev_hash,
                "row_hash": a.row_hash,
            }
            for a in rows
        ],
        "next_seq": rows[-1].seq if rows else after_seq,
        "has_more": len(rows) == limit,
    }


SIGN_IN_FAILURE_ACTIONS = ("auth.login_failed", "auth.sso_failed", "auth.sso_identity_mismatch")


@router.get("/audit-logs/sign-in-security")
def sign_in_security(db: DbDep, _: Auditor, hours: int = 24) -> dict:
    """Failed password and SSO sign-ins in the last `hours`, for the Audit page.

    Reads the audit records the sign-in code already writes; nothing new is stored.
    """
    hours = min(max(hours, 1), 24 * 30)
    since = datetime.now(UTC) - timedelta(hours=hours)
    failed = AuditLog.action.in_(SIGN_IN_FAILURE_ACTIONS) & (AuditLog.created_at >= since)
    by_action = {
        action: count
        for action, count in db.execute(
            select(AuditLog.action, func.count()).where(failed).group_by(AuditLog.action)
        ).all()
    }
    top = db.execute(
        select(
            AuditLog.ip_address,
            AuditLog.target_id,
            func.count().label("n"),
            func.max(AuditLog.created_at),
        )
        .where(failed)
        .group_by(AuditLog.ip_address, AuditLog.target_id)
        .order_by(func.count().desc())
        .limit(8)
    ).all()
    return {
        "hours": hours,
        "total": sum(by_action.values()),
        "by_action": by_action,
        "top_sources": [
            {"ip_address": ip, "account": account, "attempts": n, "last_attempt": last}
            for ip, account, n, last in top
        ],
    }


@router.get("/settings")
def get_settings(
    db: DbDep, user: Annotated[TokenUser, Depends(require_roles(ADMIN, AUDITOR, ANALYST))]
) -> dict:
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == "retention"))
    upload_row = db.scalar(select(SystemSetting).where(SystemSetting.key == "upload_retention"))
    days = (
        (row.value or {}).get("days", settings.retention_days) if row else settings.retention_days
    )
    archive = (row.value or {}).get("archive_days", 0) if row else 0
    upload_days = (
        (upload_row.value or {}).get("days", settings.upload_retention_days)
        if upload_row else settings.upload_retention_days
    )

    def cap(total: int) -> int | None:
        return effective_plan_retention(db, user.organization_id, total)

    try:
        effective = effective_event_retention(days, archive, cap)
        effective_upload = effective_upload_retention(upload_days, cap)
    except ValueError:
        # Keep the stored values visible without pretending a corrupt policy is usable.
        effective, effective_upload = None, None
    return {
        "retention_days": days,
        "archive_days": archive,
        "upload_retention_days": upload_days,
        "effective_retention_days": effective[0] if effective else None,
        "effective_archive_days": effective[1] if effective else None,
        "effective_upload_retention_days": effective_upload,
        "retention_cleanup_enabled": effective is not None and effective_upload is not None,
        "max_upload_bytes": settings.max_upload_bytes,
        "max_upload_rows": settings.max_upload_rows,
        "job_runner": settings.job_runner,
        "bind_note": "Compose publishes ports on 127.0.0.1 only.",
        "response_automation": "disabled",
    }


@router.patch("/settings")
def patch_settings(payload: SettingsPatch, db: DbDep, actor: Admin) -> dict:
    # Validate upload retention before any other setting can be mutated.
    # Acquire the license transaction lock before the retention policy lock.
    if payload.upload_retention_days is not None:
        require_plan_retention(db, actor.organization_id, payload.upload_retention_days)
    elif payload.retention_days is not None or payload.archive_days is not None:
        require_plan_retention(db, actor.organization_id, payload.retention_days or 1)
    if payload.retention_days is not None or payload.archive_days is not None:
        # Serialise policy creation; the row lock coordinates existing policies with cleanup.
        db.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:tenant, 0))"),
            {"tenant": str(actor.organization_id)},
        )
        row = db.scalar(
            select(SystemSetting).where(SystemSetting.key == "retention").with_for_update()
        )
        policy = dict(row.value) if row else {"days": settings.retention_days}
        if payload.retention_days is not None:
            policy["days"] = payload.retention_days
        if payload.archive_days is not None:
            policy["archive_days"] = payload.archive_days
        require_plan_retention(
            db, actor.organization_id,
            policy.get("days", settings.retention_days) + policy.get("archive_days", 0),
        )
        if row is None:
            db.add(SystemSetting(key="retention", value=policy))
        else:
            row.value = policy
        write_audit(
            db,
            actor_id=actor.id,
            action="retention.policy_updated",
            target_type="retention",
            details=policy,
        )
    if payload.upload_retention_days is not None:
        row = db.scalar(select(SystemSetting).where(SystemSetting.key == "upload_retention"))
        if row is None:
            db.add(
                SystemSetting(key="upload_retention", value={"days": payload.upload_retention_days})
            )
        else:
            row.value = {"days": payload.upload_retention_days}
    if any(
        value is not None
        for value in (payload.retention_days, payload.upload_retention_days, payload.archive_days)
    ):
        db.commit()
    return get_settings(db, actor)


@router.post("/events/archive/{event_id}/restore")
def restore_archived_event(event_id: UUID, db: DbDep, actor: Admin) -> dict:
    from app.core.lifecycle import restore

    row = db.scalar(select(SystemSetting).where(SystemSetting.key == "retention").with_for_update())
    policy = row.value if row else {}
    try:
        restored = restore(
            lambda sql, args: db.execute(text(sql), args),
            actor.organization_id,
            event_id,
            datetime.now(UTC),
            policy.get("days", settings.retention_days),
            policy.get("archive_days", 0),
        )
        if not restored:
            raise AppError(404, "archive_not_found", "Restorable event not found")
        write_audit(
            db,
            actor_id=actor.id,
            action="retention.event_restored",
            target_type="security_event",
            target_id=str(event_id),
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise AppError(409, "restore_conflict", "Event already exists") from exc
    return {"id": event_id, "status": "restored"}


@router.get("/commercial/packages")
def commercial_packages(
    devices: Annotated[int, Query(ge=1)], user: Reader, recommended_only: bool = False
):
    from app.core.packages import packages

    return packages(devices, recommended_only=recommended_only)
