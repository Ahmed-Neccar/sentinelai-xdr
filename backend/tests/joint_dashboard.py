from uuid import uuid4


def test_shared_filters(tenant, other_tenant):
    c = tenant.client
    root = "/api/v1/saved-searches"
    owner, reader = tenant.headers["administrator"], tenant.headers["analyst"]
    data = {"name": "Shared", "criteria": {"range": "all"}, "shared": True}
    saved = c.post(root, headers=owner, json=data)
    assert saved.status_code == 201
    path = root + "/" + saved.json()["id"]
    assert c.get(root, headers=reader).json()["items"][0]["owned"] is False
    assert c.post(path + "/run", headers=reader).status_code == 200
    assert c.delete(path, headers=reader).status_code == 404
    assert c.post(path + "/run", headers=other_tenant.headers["analyst"]).status_code == 404
    assert c.delete(path, headers=owner).is_success


def test_recovery(tenant, other_tenant):
    c = tenant.client
    root = "/api/v1/recovery-jobs"
    admin = tenant.headers["administrator"]
    from app.core.security import hash_password
    from app.models import Role, User, UserRole
    from sqlalchemy import select

    from conftest import PASSWORD

    email = f"review-{uuid4().hex}@example.com"
    with tenant.session() as db:
        role = db.scalar(select(Role).where(Role.name == "administrator"))
        user = User(
            organization_id=tenant.organization_id,
            email=email,
            hashed_password=hash_password(PASSWORD),
            full_name="Test reviewer",
        )
        db.add(user)
        db.flush()
        db.add(UserRole(organization_id=tenant.organization_id, user_id=user.id, role_id=role.id))
        db.commit()
    token = c.post(
        "/api/v1/auth/login",
        json={"organization_slug": tenant.slug, "email": email, "password": PASSWORD},
    ).json()["access_token"]
    second = {"Authorization": "Bearer " + token}
    for action in ("backup", "restore"):
        data = {"operation": action, "request_id": str(uuid4())}
        if action == "restore":
            data["backup_id"] = str(uuid4())
        created = c.post(root, headers=admin, json=data)
        assert created.status_code == 202
        path = root + "/" + created.json()["id"]
        assert c.post(root, headers=admin, json=data).json() == created.json()
        assert c.get(path, headers=other_tenant.headers["administrator"]).status_code == 404
        assert c.get(path, headers=tenant.headers["analyst"]).status_code == 403
        assert c.post(path + "/approve", headers=admin).status_code == 409
        approved = c.post(path + "/approve", headers=second)
        assert approved.status_code == 200
        result = c.get(path, headers=admin).json()
        assert result["status"] == "approved"
        assert result["requester"] != result["approver"]
        assert c.post(path + "/approve", headers=second).status_code == 409
