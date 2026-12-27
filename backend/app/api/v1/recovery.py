"""Approval records only. No shell, storage credentials or restore execution."""

from typing import Literal
from uuid import UUID

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict
from sqlalchemy import text

from app.api.deps import DbDep
from app.api.v1.licensing import Admin
from app.audit.service import write_audit
from app.core.errors import AppError
from app.schemas.common import TokenUser

router = APIRouter(prefix="/recovery-jobs", tags=["recovery"])


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: Literal["backup", "restore"]
    request_id: UUID
    backup_id: UUID | None = None


def scope(actor: TokenUser, key: UUID) -> dict:
    return {"org": str(actor.organization_id), "id": str(key), "actor": str(actor.id)}


@router.get("/{key}")
def get_job(key: UUID, db: DbDep, actor: Admin) -> dict:
    row = (
        db.execute(
            text(
                "SELECT "
                "id,operation,backup_id,requester,approver,requested_at,approved_at "
                "FROM recovery_jobs WHERE organization_id=:org AND id=:id "
            ),
            scope(actor, key),
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise AppError(404, "not_found", "Recovery job not found")
    return {**row, "status": "approved" if row["approver"] else "requested"}


def record(db: DbDep, actor: TokenUser, job: dict) -> None:
    write_audit(
        db,
        actor_id=actor.id,
        action="recovery." + job["status"],
        target_type="recovery_job",
        target_id=str(job["id"]),
        details={"operation": job["operation"]},
    )
    db.commit()


@router.post("", status_code=202)
def request_job(payload: Request, db: DbDep, actor: Admin) -> dict:
    if (payload.operation == "restore") != (payload.backup_id is not None):
        raise AppError(422, "invalid_backup", "Only restore requires a backup ID")
    args = {
        **scope(actor, payload.request_id),
        "operation": payload.operation,
        "backup": str(payload.backup_id) if payload.backup_id else None,
    }
    created = db.scalar(
        text(
            "INSERT INTO recovery_jobs "
            "(organization_id,id,requester,operation,backup_id) VALUES "
            "(:org,:id,:actor,:operation,:backup) ON CONFLICT "
            "(organization_id,id) DO NOTHING RETURNING id "
        ),
        args,
    )
    job = get_job(payload.request_id, db, actor)
    if created:
        record(db, actor, job)
    elif (str(job["requester"]), job["operation"], str(job["backup_id"])) != (
        args["actor"],
        payload.operation,
        str(payload.backup_id),
    ):
        raise AppError(409, "request_conflict", "Request ID already in use")
    return job


@router.post("/{key}/approve")
def approve(key: UUID, db: DbDep, actor: Admin) -> dict:
    updated = db.scalar(
        text(
            "UPDATE recovery_jobs SET "
            "approver=:actor,approved_at=CURRENT_TIMESTAMP WHERE "
            "organization_id=:org AND id=:id AND requester<>:actor AND approver "
            "IS NULL RETURNING id "
        ),
        scope(actor, key),
    )
    job = get_job(key, db, actor)
    if not updated:
        raise AppError(
            409, "approval_conflict", "Requires a second administrator and pending request"
        )
    record(db, actor, job)
    return job
