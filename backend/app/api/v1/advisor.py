from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.api.deps import DbDep, client_ip, require_roles
from app.audit.service import write_audit
from app.core.advisor import advise, plan
from app.core.config import settings
from app.core.errors import AppError
from app.core.lifecycle import restore
from app.core.permissions import ADMIN, MUTATE_CASES, READ_EVENTS
from app.models import Case, SystemSetting
from app.schemas.common import TokenUser

router = APIRouter(tags=["advisory and retention"])
Admin = Annotated[TokenUser, Depends(require_roles(ADMIN))]
Reader = Annotated[TokenUser, Depends(require_roles(*READ_EVENTS))]
Writer = Annotated[TokenUser, Depends(require_roles(*MUTATE_CASES))]


class Question(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(max_length=160)


@router.post("/event-search/natural")
def natural(payload: Question, db: DbDep, actor: Reader):
    try:
        sql, params = plan(payload.question, actor.organization_id, datetime.now(UTC))
    except ValueError as exc:
        raise AppError(422, "invalid_question", str(exc)) from None
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SET LOCAL statement_timeout = '1500ms'"))
    return {"criteria": params, "items": db.execute(text(sql), params).mappings().all()}


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: str = Field(default="review", max_length=32)


@router.post("/cases/{case_id}/advice")
def advice(case_id: UUID, payload: Decision, db: DbDep, actor: Writer, request: Request):
    case = db.scalar(
        select(Case).where(Case.organization_id == actor.organization_id, Case.id == case_id)
    )
    if case is None:
        raise AppError(404, "not_found", "Case unavailable")

    def record(entry):
        write_audit(
            db,
            actor_id=actor.id,
            action="case.advice." + entry["decision"],
            target_type="case",
            target_id=str(case_id),
            details=entry,
            ip_address=client_ip(request),
        )

    result = advise(case.status, case.severity, payload.decision, record)
    db.commit()
    if result["decision"] == "blocked":
        raise AppError(403, "advice_only", "Execution disabled")
    return result


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    days: int = Field(ge=1, le=3650)
    archive_days: int = Field(ge=0, le=3650)


def retention_row(db, actor):
    return db.scalar(
        select(SystemSetting)
        .where(
            SystemSetting.organization_id == actor.organization_id, SystemSetting.key == "retention"
        )
        .with_for_update()
    )


@router.put("/retention/events")
def configure(payload: Policy, db: DbDep, actor: Admin, request: Request):
    row = retention_row(db, actor)
    if row is None:
        row = SystemSetting(organization_id=actor.organization_id, key="retention")
        db.add(row)
    row.value = payload.model_dump()
    write_audit(
        db,
        actor_id=actor.id,
        action="retention.configured",
        target_type="organization",
        target_id=str(actor.organization_id),
        details=row.value,
        ip_address=client_ip(request),
    )
    db.commit()
    return payload


@router.post("/retention/events/{key}/restore")
def recover(key: UUID, db: DbDep, actor: Admin, request: Request):
    row = retention_row(db, actor)
    policy = Policy.model_validate(
        {"days": settings.retention_days, "archive_days": 0, **(row.value if row else {})}
    )
    try:
        restored = restore(
            lambda sql, args: db.execute(text(sql), args),
            actor.organization_id,
            key,
            datetime.now(UTC),
            **policy.model_dump(),
        )
    except IntegrityError:
        db.rollback()
        raise AppError(409, "restore_conflict", "Event already present") from None
    if not restored:
        raise AppError(404, "not_found", "Archive unavailable")
    write_audit(
        db,
        actor_id=actor.id,
        action="retention.restored",
        target_type="security_event",
        target_id=str(key),
        details=policy.model_dump(),
        ip_address=client_ip(request),
    )
    db.commit()
    return {"id": key, "restored": True}
