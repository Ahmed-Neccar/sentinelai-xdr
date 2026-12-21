import json
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from uuid import uuid4

from app.core.errors import AppError, http_exception_handler, unhandled_exception_handler
from deploy.patroni_config import NODES, simulate
from starlette.exceptions import HTTPException
from starlette.requests import Request

REPO_ROOT = Path(__file__).resolve().parents[2]


class Contract(unittest.IsolatedAsyncioTestCase):
    async def test_legacy_errors(self):
        request = Request({"type": "http", "path": "/api/v1/users", "headers": []})
        for error, code in [
            (HTTPException(404), "http_404"),
            (AppError(403, "forbidden", "Denied"), "forbidden"),
        ]:
            response = await http_exception_handler(request, error)
            self.assertEqual(response.status_code, error.status_code)
            self.assertEqual(
                json.loads(response.body),
                {"error": {"code": code, "message": error.detail, "details": {}}},
            )
        response = await unhandled_exception_handler(request, RuntimeError("synthetic-private"))
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.headers["API-Version"], "1")
        self.assertNotIn(b"synthetic-private", response.body)


class RoundTwo(unittest.TestCase):
    def test_provision(self):
        modules = {
            k: MagicMock()
            for k in (
                "sqlalchemy",
                "sqlalchemy.orm",
                "app.core.bootstrap",
                "app.core.security",
                "app.db.session",
                "app.models",
                "app.audit.service",
            )
        }
        session = modules["app.db.session"]
        db = session.SessionLocal.return_value.__enter__.return_value
        models = modules["app.models"]
        org = models.Organization.return_value.id = uuid4()
        uid = models.User.return_value.id = uuid4()
        audit = modules["app.audit.service"].write_audit
        with patch.dict(sys.modules, modules):
            create = runpy.run_path(str(REPO_ROOT / "backend/app/core/tenants.py"))[
                "create_organization"
            ]
            args = ("demo", "Demo", "test@example.invalid", "synthetic-demo")
            db.scalar.side_effect = [True, None, None, None, MagicMock()]
            self.assertRaises(ValueError, create, *args)
            self.assertRaises(RuntimeError, create, *args)
            audit.assert_not_called()
            db.commit.assert_not_called()
            create(*args)
            session.set_organization_context.assert_called_with(db, org)
            self.assertEqual(models.UserRole.call_args.kwargs["user_id"], uid)
            audit.assert_called_once_with(
                db,
                actor_id=None,
                action="organization.create",
                target_type="organization",
                target_id=str(org),
                details={"initial_admin_id": str(uid)},
            )
            db.commit.assert_called_once()

    def test_failover(self):
        positions = dict(pg1=105, pg2=101, pg3=103)

        def drill(primary):
            return simulate(NODES, NODES, positions, 100, fenced=True, former_primary=primary)

        self.assertEqual(drill("pg1"), "pg3")
        self.assertEqual(drill("pg3"), "pg1")
        self.assertIsNone(drill("unknown"))
        self.assertIsNone(simulate(NODES, ["pg1"], positions, 100, fenced=True))

    def test_denied_operation_audit(self):
        from types import ModuleType
        from typing import Annotated

        from fastapi import Depends
        from pydantic import BaseModel

        deps = ModuleType("app.api.deps")
        deps.DbDep = Annotated[object, Depends(lambda: None)]
        deps.get_current_user = lambda: None
        schemas = ModuleType("app.schemas.common")
        schemas.TokenUser = BaseModel
        modules = {k: MagicMock() for k in ("sqlalchemy", "app.db.session", "app.audit.service")}
        modules.update({"app.api.deps": deps, "app.schemas.common": schemas})
        with patch.dict(sys.modules, modules):
            api = runpy.run_path(str(REPO_ROOT / "backend/app/api/v1/api_keys.py"))
            db = MagicMock()
            actor, org, key = uuid4(), uuid4(), uuid4()
            audit = modules["app.audit.service"].write_audit
            audit.side_effect = lambda *args, **kwargs: db.commit.assert_not_called()
            with self.assertRaises(AppError) as denied:
                api["execute"](db, actor, api["manage"], org, ["auditor"], "rotate", key)
            self.assertEqual(denied.exception.status_code, 403)
            db.execute.assert_not_called()
            audit.assert_called_once_with(
                db,
                actor_id=actor,
                action="api_key.denied",
                target_type="api_key",
                target_id=str(key),
                details={"operation": "rotate"},
            )
            db.commit.assert_called_once()
