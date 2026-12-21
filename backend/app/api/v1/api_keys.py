from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response
from sqlalchemy import text

from app.api.deps import DbDep, get_current_user
from app.audit.service import write_audit
from app.core.api_keys import identify, manage
from app.core.errors import AppError
from app.db.session import set_organization_context
from app.schemas.common import TokenUser

router = APIRouter(prefix="/api-keys", tags=["api-keys"])
Actor = Annotated[TokenUser, Depends(get_current_user)]


def execute(db, actor, operation, *args):
    requested = args[2] if operation is manage else "identify"

    def audit(action, key_id):
        write_audit(
            db,
            actor_id=actor,
            action="api_key." + action,
            target_type="api_key",
            target_id=str(key_id) if key_id else None,
            details={"operation": requested},
        )

    try:
        result = operation(lambda sql, params: db.execute(text(sql), params), audit, *args)
    except PermissionError as exc:
        db.commit()
        raise AppError(403, "forbidden", "Access denied") from exc
    db.commit()
    return result


@router.post("")
def issue(db: DbDep, user: Actor, response: Response, days: int = Query(30, ge=1, le=90)):
    response.headers["Cache-Control"] = "no-store"
    return execute(db, user.id, manage, user.organization_id, user.roles, "issue", None, days)


@router.post("/{key_id}/{action}")
def change(
    key_id: UUID,
    action: Literal["rotate", "revoke"],
    db: DbDep,
    user: Actor,
    response: Response,
    days: int = Query(30, ge=1, le=90),
):
    response.headers["Cache-Control"] = "no-store"
    return execute(db, user.id, manage, user.organization_id, user.roles, action, key_id, days)


def api_key_dependency(
    org: UUID,
    key_id: UUID,
    db: DbDep,
    response: Response,
    authorization: Annotated[str, Header(max_length=128)],
):
    response.headers["Cache-Control"] = "no-store"
    set_organization_context(db, org)
    if not db.scalar(text("SELECT 1 FROM organizations WHERE id=:org"), {"org": org}):
        raise AppError(403, "forbidden", "Access denied")
    secret = authorization[7:] if authorization.startswith("ApiKey ") else ""
    return execute(db, None, identify, org, key_id, secret)


@router.get("/{org}/{key_id}/identity")
def identity(principal: Annotated[dict, Depends(api_key_dependency)]) -> dict:
    return principal
