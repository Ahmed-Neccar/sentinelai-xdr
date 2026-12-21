"""Versioned search definitions are stored by the client and reauthorized on every run."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal, Self
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import func, select

from app.api.deps import DbDep, require_roles
from app.core.permissions import READ_EVENTS
from app.models import SecurityEvent
from app.schemas.common import TokenUser

router = APIRouter(tags=["event search"])
Reader = Annotated[TokenUser, Depends(require_roles(*READ_EVENTS))]
Text = Annotated[str, Field(min_length=1, max_length=200)]
HOURS = {"1h": 1, "24h": 24, "7d": 168}


class EventSearch(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    version: Literal["v1"] = "v1"
    host: Text | None = None
    type: Text | None = None
    severity: Text | None = None
    source: UUID | None = None
    query: Text | None = None
    range: Literal["1h", "24h", "7d", "all", "fixed"] = "24h"
    start: AwareDatetime | None = None
    end: AwareDatetime | None = None
    order: Literal["asc", "desc"] = "desc"

    @model_validator(mode="after")
    def bounds(self) -> Self:
        if self.range == "fixed":
            if not self.start or not self.end or self.start >= self.end:
                raise ValueError("Fixed ranges require start before end")
        elif self.start or self.end:
            raise ValueError("Use fixed for explicit dates")
        return self

    def statement(self, organization: UUID, now: datetime):
        e = SecurityEvent
        stmt = select(e.id, e.event_time, e.event_type, e.host_id, e.severity).where(
            e.organization_id == organization
        )
        for column, value in (
            (e.host_id, self.host),
            (e.event_type, self.type),
            (e.severity, self.severity),
            (e.data_source_id, self.source),
        ):
            if value is not None:
                stmt = stmt.where(column == value)
        if self.query:
            stmt = stmt.where(
                e.host_id.icontains(self.query, autoescape=True)
                | e.event_type.icontains(self.query, autoescape=True)
            )
        if self.range in HOURS:
            stmt = stmt.where(
                e.event_time >= now - timedelta(hours=HOURS[self.range]), e.event_time < now
            )
        elif self.range == "fixed":
            stmt = stmt.where(e.event_time >= self.start, e.event_time < self.end)
        return stmt


@router.post("/event-search")
def search(
    criteria: EventSearch,
    db: DbDep,
    actor: Reader,
    page: Annotated[int, Field(ge=1, le=1000000)] = 1,
    size: Annotated[int, Field(ge=1, le=100)] = 20,
) -> dict:
    now = datetime.now(UTC)
    stmt = criteria.statement(actor.organization_id, now)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    e = SecurityEvent
    order = (e.event_time.desc(), e.id.desc()) if criteria.order == "desc" else (e.event_time, e.id)
    rows = db.execute(stmt.order_by(*order).offset((page - 1) * size).limit(size)).mappings()
    return {
        "criteria": criteria,
        "as_of": now,
        "page": page,
        "size": size,
        "total": total,
        "items": [dict(row) for row in rows],
    }


@router.post("/assistant/events")
def summarize(criteria: EventSearch, db: DbDep, actor: Reader) -> dict:
    """Return deterministic evidence references without passing event content to a model."""
    from app.core.config import settings
    from app.core.errors import AppError

    if not settings.assistant_enabled:
        raise AppError(404, "disabled", "Assistant disabled")
    result = search(criteria, db, actor, page=1, size=10)
    return {
        "as_of": result["as_of"],
        "matched": result["total"],
        "summary": f'{result["total"]} matching events. Showing {len(result["items"])} references.',
        "sources": [
            {"time": row["event_time"], "href": f'/api/v1/events/{row["id"]}'}
            for row in result["items"]
        ],
    }
