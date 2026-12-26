from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import DbDep, require_roles
from app.audit.service import write_audit
from app.core import licensing
from app.core.permissions import ADMIN
from app.schemas.common import TokenUser

router = APIRouter(prefix="/commercial/license", tags=["commercial"])
Admin = Annotated[TokenUser, Depends(require_roles(ADMIN))]


class SignedLicense(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: str = Field(min_length=1, max_length=4096)
    signature: str = Field(min_length=1, max_length=128)


@router.get("")
def license_status(db: DbDep, actor: Admin) -> dict:
    result = licensing.status(db, actor.organization_id)
    db.commit()
    return result


@router.post("")
def apply_license(payload: SignedLicense, db: DbDep, actor: Admin) -> dict:
    value = licensing.activate(db, actor.organization_id, payload.body, payload.signature)
    write_audit(
        db,
        actor_id=actor.id,
        action="commercial.license_applied",
        target_type="organization",
        target_id=str(actor.organization_id),
        details={"revision": value["revision"], "kind": value["kind"]},
    )
    result = licensing.status(db, actor.organization_id)
    db.commit()
    return result
