import asyncio
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.api.deps import DbDep, client_ip, require_roles
from app.audit.service import write_audit
from app.core.advisor import advise, plan, valid_basis, verify_search
from app.core.ai_providers import REVIEW_STEPS, generate
from app.core.ai_reports import report
from app.core.config import settings
from app.core.errors import AppError
from app.core.licensing import require_plan_feature, require_plan_retention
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
    require_plan_feature(db, actor.organization_id, "ai")
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SET LOCAL statement_timeout = '1500ms'"))
    try:
        result = report(
            payload.question, actor.organization_id,
            lambda query, args: db.execute(text(query), args).mappings().all(),
        )
        if result:
            return result
        sql, params = plan(payload.question, actor.organization_id, datetime.now(UTC))
        items = db.execute(text(sql), params).mappings().all()
        verify_search(items, params)
    except LookupError:
        raise AppError(404, "not_found", "Evidence unavailable") from None
    except ValueError as exc:
        raise AppError(422, "invalid_question", str(exc)) from None
    return {"criteria": params, "items": items}


class ReviewBasis(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: UUID
    status: str = Field(max_length=32)
    severity: str = Field(max_length=32)
    policy: Literal["v1"]


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: str = Field(default="review", max_length=32)
    language: Literal["tr", "en"] = "tr"
    provider: Literal["ollama", "cloud"] = "ollama"
    basis: ReviewBasis | None = None


@router.post("/cases/{case_id}/advice")
def advice(case_id: UUID, payload: Decision, db: DbDep, actor: Writer, request: Request):
    query = select(Case).where(Case.organization_id == actor.organization_id, Case.id == case_id)
    feedback = payload.decision in ("accept", "reject")
    case = db.scalar(query.with_for_update() if feedback else query)
    if case is None:
        raise AppError(404, "not_found", "Case unavailable")
    require_plan_feature(db, actor.organization_id, "ai")

    def record(entry):
        write_audit(
            db,
            actor_id=actor.id,
            action="case.advice." + entry["decision"],
            target_type="case",
            target_id=str(case_id),
            details={
                "decision": entry["decision"],
                "provider": payload.provider,
                "state": entry.get("state", "requested"),
            },
            ip_address=client_ip(request),
        )

    status, severity = case.status, case.severity
    if feedback and (
        payload.basis is None or payload.basis.case_id != case_id or payload.basis.status != status
        or payload.basis.severity != severity
    ):
        raise AppError(409, "stale_advice", "Review the updated case first")
    if not valid_basis(status, severity):
        raise AppError(422, "invalid_basis", "Case evidence unavailable")
    result = advise(status, severity, payload.decision, record, payload.language)
    result["basis"]["case_id"] = str(case_id)
    db.commit()
    if result["decision"] == "blocked":
        raise AppError(403, "advice_only", "Execution disabled")
    if result["decision"] == "review":
        model = asyncio.run(
            generate(
                payload.provider, status, severity, payload.language, admin=ADMIN in actor.roles
            )
        )
        if model["state"] == "ok" and model.get("text") not in REVIEW_STEPS[payload.language]:
            model = {"state": "invalid"}
        latest = db.scalar(query.execution_options(populate_existing=True))
        stale = latest is None or (latest.status, latest.severity) != (status, severity)
        record(dict(decision="model", state="stale" if stale else model["state"]))
        db.commit()
        if stale:
            raise AppError(409, "stale_advice", "Review the updated case first")
        if model["state"] == "denied":
            raise AppError(403, "provider_denied", "Cloud access disabled")
        result["model"] = {"provider": payload.provider, **model}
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
    require_plan_retention(db, actor.organization_id, payload.days + payload.archive_days)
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
