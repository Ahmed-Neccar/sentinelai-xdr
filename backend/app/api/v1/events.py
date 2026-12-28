import ipaddress
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import cast, func, select, true
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import aliased

from app.api.deps import DbDep, require_roles
from app.core.errors import AppError
from app.core.permissions import READ_EVENTS
from app.models import DataSource, SecurityEvent
from app.schemas.common import Page, TokenUser

router = APIRouter(prefix="/events", tags=["events"])


def _ip_filter(value: str, name: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise AppError(400, "invalid_ip", f"{name} is not a valid IP address") from exc
Reader = Annotated[TokenUser, Depends(require_roles(*READ_EVENTS))]


@router.get("")
def list_events(
    db: DbDep,
    _: Reader,
    page: int = 1,
    page_size: int = 20,
    event_type: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    host_id: str | None = None,
    severity: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    time_from: datetime | None = Query(default=None, alias="from"),
    time_to: datetime | None = Query(default=None, alias="to"),
) -> Page[dict]:
    page_size = min(max(page_size, 1), 100)
    page = max(page, 1)
    stmt = select(SecurityEvent)
    count_stmt = select(func.count().label("total")).select_from(SecurityEvent)
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
        count_stmt = count_stmt.where(SecurityEvent.event_type == event_type)
    if src_ip:
        source = cast(str(_ip_filter(src_ip, "src_ip")), INET)
        stmt = stmt.where(SecurityEvent.src_ip == source)
        count_stmt = count_stmt.where(SecurityEvent.src_ip == source)
    if dst_ip:
        destination = cast(str(_ip_filter(dst_ip, "dst_ip")), INET)
        stmt = stmt.where(SecurityEvent.dst_ip == destination)
        count_stmt = count_stmt.where(SecurityEvent.dst_ip == destination)
    if host_id:
        stmt = stmt.where(SecurityEvent.host_id == host_id)
        count_stmt = count_stmt.where(SecurityEvent.host_id == host_id)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity)
        count_stmt = count_stmt.where(SecurityEvent.severity == severity)
    if time_from:
        stmt = stmt.where(SecurityEvent.event_time >= time_from)
        count_stmt = count_stmt.where(SecurityEvent.event_time >= time_from)
    if time_to:
        stmt = stmt.where(SecurityEvent.event_time <= time_to)
        count_stmt = count_stmt.where(SecurityEvent.event_time <= time_to)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(SecurityEvent.event_type.ilike(like) | SecurityEvent.host_id.ilike(like))
        count_stmt = count_stmt.where(
            SecurityEvent.event_type.ilike(like) | SecurityEvent.host_id.ilike(like)
        )
    # In READ COMMITTED, separate count and page queries can disagree when retention
    # or ingestion commits between them. One statement also preserves the count for
    # an empty/out-of-range page (the aggregate always emits one row).
    totals = count_stmt.subquery()
    page_rows = (
        stmt.order_by(SecurityEvent.event_time.desc(), SecurityEvent.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .subquery()
    )
    page_event = aliased(SecurityEvent, page_rows)
    result = db.execute(
        select(totals.c.total, page_event)
        .select_from(totals.outerjoin(page_rows, true()))
        .order_by(page_rows.c.event_time.desc(), page_rows.c.id.desc())
    ).all()
    total = result[0][0]
    rows = [event for _, event in result if event is not None]
    source_ids = {event.data_source_id for event in rows if event.data_source_id is not None}
    sources = (
        db.scalars(select(DataSource).where(DataSource.id.in_(source_ids))).all()
        if source_ids
        else []
    )
    sources_by_id = {source.id: source for source in sources}
    return Page(
        items=[
            _event(
                event,
                sources_by_id.get(event.data_source_id) if event.data_source_id else None,
            )
            for event in rows
        ],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.get("/{event_id}")
def get_event(event_id: UUID, db: DbDep, _: Reader) -> dict:
    event = db.get(SecurityEvent, event_id)
    if event is None:
        raise AppError(404, "not_found", "Event not found")
    source = db.get(DataSource, event.data_source_id) if event.data_source_id else None
    return _event(event, source=source, include_raw=True)


def _event(
    event: SecurityEvent,
    source: DataSource | None = None,
    include_raw: bool = False,
) -> dict:
    payload = {
        "id": event.id,
        "event_time": event.event_time,
        "ingested_at": event.ingested_at,
        "event_type": event.event_type,
        "src_ip": str(event.src_ip) if event.src_ip else None,
        "dst_ip": str(event.dst_ip) if event.dst_ip else None,
        "src_port": event.src_port,
        "dst_port": event.dst_port,
        "host_id": event.host_id,
        "severity": event.severity,
        "attributes": event.attributes,
        "schema_version": event.schema_version,
        "dedup_key": event.dedup_key,
        "data_source_id": event.data_source_id,
        "source_name": source.name if source else None,
        "source_type": source.source_type if source else None,
        "ingestion_job_id": event.ingestion_job_id,
    }
    if include_raw:
        payload["raw_payload"] = event.raw_payload
    return payload
