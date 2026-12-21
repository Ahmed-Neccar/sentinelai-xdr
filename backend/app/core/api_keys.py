"""SQL executor and audit callback share the caller's transaction."""

import hashlib
import secrets
import time
from uuid import uuid4

from app.core.permissions import MANAGE_USERS, has_any


def manage(run, audit, org, roles, action, key_id=None, days=30):
    if not has_any(roles, MANAGE_USERS):
        audit("denied", key_id)
        raise PermissionError
    if action not in ("issue", "rotate", "revoke") or not 1 <= days <= 90:
        raise ValueError
    now = int(time.time())
    if action == "issue":
        key_id = str(uuid4())
    params = {"org": str(org), "id": str(key_id), "now": now}
    if action == "revoke":
        sql = (
            "UPDATE tenant_api_keys SET revoked=true "
            "WHERE organization_id=:org AND id=:id AND NOT revoked"
        )
        result = {"id": key_id}
    else:
        secret = secrets.token_urlsafe(32)
        params.update(digest=hashlib.sha256(secret.encode()).hexdigest(), expiry=now + days * 86400)
        if action == "issue":
            sql = (
                "INSERT INTO tenant_api_keys (organization_id,id,digest,expires_at) "
                "VALUES (:org,:id,:digest,:expiry)"
            )
        else:
            sql = (
                "UPDATE tenant_api_keys SET digest=:digest,expires_at=:expiry"
                " WHERE organization_id=:org AND id=:id AND NOT revoked AND expires_at>:now"
            )
        result = {"id": key_id, "key": secret, "expires_at": params["expiry"]}
    if run(sql, params).rowcount != 1:
        audit("denied", key_id)
        raise PermissionError
    audit(action, key_id)
    return result


def identify(run, audit, org, key_id, secret):
    row = run(
        "SELECT digest FROM tenant_api_keys WHERE organization_id=:org AND id=:id "
        "AND NOT revoked AND expires_at>:now",
        {"org": str(org), "id": str(key_id), "now": int(time.time())},
    ).fetchone()
    if not row or not secrets.compare_digest(row[0], hashlib.sha256(secret.encode()).hexdigest()):
        audit("denied", key_id)
        raise PermissionError
    audit("identify", key_id)
    return {"organization_id": org, "scope": "tenant:identify"}
