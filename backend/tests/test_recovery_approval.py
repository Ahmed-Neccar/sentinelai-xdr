"""Exercise the request lifecycle with SQL and an isolated audit sink."""

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace as NS
from typing import Annotated
from unittest.mock import Mock, patch
from uuid import uuid4

import pytest
from app.core.errors import AppError
from fastapi import Depends
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session


def test_second_approval():
    dep = Annotated[object, Depends(lambda: None)]
    audit = Mock()
    with patch.dict(
        sys.modules,
        {
            "app.api.deps": NS(DbDep=dep),
            "app.api.v1.licensing": NS(Admin=dep),
            "app.audit.service": NS(write_audit=audit),
        },
    ):
        path = Path(__file__).parents[1] / "app/api/v1/recovery.py"
        spec = importlib.util.spec_from_file_location("recovery", path)
        api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api)
    actor = NS(id=uuid4(), organization_id=uuid4())
    peer = NS(id=uuid4(), organization_id=actor.organization_id)
    with Session(create_engine("sqlite://")) as db:
        db.execute(
            text("""CREATE TABLE recovery_jobs (
            organization_id, id, requester, approver, operation, backup_id,
            requested_at DEFAULT CURRENT_TIMESTAMP, approved_at,
            PRIMARY KEY(organization_id,id))""")
        )
        for operation in ("backup", "restore"):
            key = uuid4()
            req = api.Request(
                request_id=key,
                operation=operation,
                backup_id=uuid4() if operation == "restore" else None,
            )
            job = api.request_job(req, db, actor)
            assert api.request_job(req, db, actor) == job
            with pytest.raises(AppError):
                api.approve(key, db, actor)
            assert api.approve(key, db, peer)["status"] == "approved"
            with pytest.raises(AppError):
                api.approve(key, db, peer)
        assert audit.call_count == 4
