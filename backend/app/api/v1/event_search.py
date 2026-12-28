"""Versioned search definitions are optionally saved per user and reauthorized on every run."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal, Self
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import func, select, text, true

from app.api.deps import DbDep, require_roles
from app.core.ai_reports import validate_events
from app.core.errors import AppError
from app.core.permissions import READ_EVENTS
from app.core.scale import BUDGET, event_window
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
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text(BUDGET))
    stmt = criteria.statement(actor.organization_id, now)
    # One statement keeps the total and page in the same READ COMMITTED snapshot.
    # A singleton aggregate LEFT JOIN also retains the total for an empty page.
    totals = select(func.count().label("total")).select_from(stmt.subquery()).subquery()
    e = SecurityEvent
    order = (e.event_time.desc(), e.id.desc()) if criteria.order == "desc" else (e.event_time, e.id)
    page_rows = stmt.order_by(*order).offset((page - 1) * size).limit(size).subquery()
    page_order = (
        (page_rows.c.event_time.desc(), page_rows.c.id.desc())
        if criteria.order == "desc"
        else (page_rows.c.event_time, page_rows.c.id)
    )
    rows = db.execute(
        select(totals.c.total, *page_rows.c)
        .select_from(totals.outerjoin(page_rows, true()))
        .order_by(*page_order)
    ).mappings().all()
    return {
        "criteria": criteria,
        "as_of": now,
        "page": page,
        "size": size,
        "total": rows[0]["total"],
        "items": [
            {key: value for key, value in row.items() if key != "total"}
            for row in rows
            if row["id"] is not None
        ],
    }


@router.post("/assistant/events")
def summarize(criteria: EventSearch, db: DbDep, actor: Reader) -> dict:
    """Return deterministic evidence references without passing event content to a model."""
    from app.core.config import settings

    if not settings.assistant_enabled:
        raise AppError(404, "disabled", "Assistant disabled")
    now = datetime.now(UTC)
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text(BUDGET))
    # Count and cite the same snapshot even if ingestion commits during the request.
    e = SecurityEvent
    order = (e.event_time.desc(), e.id.desc()) if criteria.order == "desc" else (e.event_time, e.id)
    stmt = criteria.statement(actor.organization_id, now).add_columns(
        func.count().over().label("matched")
    )
    rows = db.execute(stmt.order_by(*order).limit(10)).mappings().all()
    try:
        validate_events(rows)
    except LookupError:
        raise AppError(404, "not_found", "Evidence unavailable") from None
    matched = rows[0]["matched"] if rows else 0
    return {
        "as_of": now,
        "matched": matched,
        "summary": f"{matched} matching events. Showing {len(rows)} references.",
        "sources": [
            {"time": row["event_time"], "href": f"/api/v1/events/{row['id']}"}
            for row in rows
        ],
    }


class SavedSearch(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=100)
    criteria: EventSearch
    shared: bool = Field(default=False, strict=True)


def _scope(actor: TokenUser) -> dict:
    return {"org": str(actor.organization_id), "owner": str(actor.id)}


@router.post("/saved-searches", status_code=201)
def save_search(payload: SavedSearch, db: DbDep, actor: Reader) -> dict:
    key = uuid4()
    db.execute(
        text(
            "INSERT INTO saved_event_searches "
            "(id, organization_id, owner_id, name, criteria, shared) "
            "VALUES (:id, :org, :owner, :name, :criteria, :shared)"
        ),
        {
            **_scope(actor),
            "id": str(key),
            "name": payload.name,
            "shared": payload.shared,
            "criteria": payload.criteria.model_dump_json(),
        },
    )
    db.commit()
    return {"id": key, "owned": True, **payload.model_dump()}


@router.get("/saved-searches")
def saved_searches(
    db: DbDep,
    actor: Reader,
    page: Annotated[int, Field(ge=1, le=1000000)] = 1,
    size: Annotated[int, Field(ge=1, le=100)] = 20,
) -> dict:
    args = _scope(actor)
    total = db.scalar(
        text(
            "SELECT count(*) FROM saved_event_searches "
            "WHERE organization_id=:org AND (owner_id=:owner OR shared)"
        ),
        args,
    )
    rows = db.execute(
        text(
            "SELECT id, name, criteria, shared, owner_id=:owner FROM saved_event_searches "
            "WHERE organization_id=:org AND (owner_id=:owner OR shared)"
            " ORDER BY name, id LIMIT :size OFFSET :offset"
        ),
        {**args, "size": size, "offset": (page - 1) * size},
    )
    return {
        "total": total,
        "page": page,
        "size": size,
        "items": [
            {
                "id": key,
                "name": name,
                "shared": bool(shared),
                "owned": bool(owned),
                "criteria": EventSearch.model_validate_json(criteria),
            }
            for key, name, criteria, shared, owned in rows
        ],
    }


@router.post("/saved-searches/{key}/run")
def run_saved_search(
    key: UUID,
    db: DbDep,
    actor: Reader,
    page: Annotated[int, Field(ge=1, le=1000000)] = 1,
    size: Annotated[int, Field(ge=1, le=100)] = 20,
) -> dict:
    raw = db.scalar(
        text(
            "SELECT criteria FROM saved_event_searches "
            "WHERE organization_id=:org AND (owner_id=:owner OR shared)"
            " AND id=:id"
        ),
        {**_scope(actor), "id": str(key)},
    )
    if raw is None:
        raise AppError(404, "not_found", "Saved search not found")
    return search(EventSearch.model_validate_json(raw), db, actor, page, size)


@router.delete("/saved-searches/{key}")
def delete_saved_search(key: UUID, db: DbDep, actor: Reader) -> dict:
    deleted = db.scalar(
        text(
            "DELETE FROM saved_event_searches "
            "WHERE organization_id=:org AND owner_id=:owner AND id=:id RETURNING id"
        ),
        {**_scope(actor), "id": str(key)},
    )
    if deleted is None:
        raise AppError(404, "not_found", "Saved search not found")
    db.commit()
    return {"id": key, "deleted": True}


@router.get("/event-window")
def window(
    db: DbDep,
    actor: Reader,
    before_time: AwareDatetime | None = None,
    before_id: UUID | None = None,
    size: Annotated[int, Field(ge=1, le=100)] = 50,
) -> dict:
    if (before_time is None) != (before_id is None):
        raise AppError(400, "invalid_cursor", "Provide both event time and ID")
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text(BUDGET))
    return event_window(
        lambda sql, args: db.execute(text(sql), args).mappings(),
        actor.organization_id,
        size,
        (before_time, before_id) if before_time else None,
    )
