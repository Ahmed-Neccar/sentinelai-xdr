"""Offline handler tests. Only the saved-search SQL runs against a database."""

import importlib.util
import sqlite3
import sys
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace as NS
from typing import Annotated
from unittest.mock import MagicMock, patch
from uuid import uuid4

from app.core.errors import AppError
from fastapi import Depends


def load_handlers():
    deps = NS(
        DbDep=Annotated[object, Depends(lambda: None)],
        require_roles=lambda *roles: lambda: None,
        client_ip=lambda request: None,
    )
    sql = MagicMock()
    sql.text = str
    models = MagicMock()
    audit = MagicMock()
    modules = {
        "app.api.deps": deps,
        "app.audit.service": audit,
        "app.models": models,
        "app.response": NS(ip_block=NS(EXECUTED={"block_source_ip": None})),
        "app.response.notify": MagicMock(),
        "sqlalchemy": sql,
        "sqlalchemy.orm": MagicMock(),
        "sqlalchemy.exc": MagicMock(),
    }
    loaded = []
    with patch.dict(sys.modules, modules):
        for name in ("cases", "event_search"):
            path = Path(__file__).parents[1] / "app/api/v1" / (name + ".py")
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            loaded.append(mod)
    return *loaded, audit.write_audit


class CommercialWorkflow(unittest.TestCase):
    def setUp(self):
        self.c, self.s, self.audit = load_handlers()
        self.actor = NS(id=uuid4(), organization_id=uuid4())
        self.db = MagicMock()
        self.case = uuid4()
        self.now = datetime.now(UTC)

    def test_queue_assignment_status_and_timeline(self):
        c, db, actor = self.c, self.db, self.actor
        db.scalar.return_value = 0
        db.scalars.return_value.all.return_value = []
        c.list_cases(db, actor, assigned_to=actor.id, status="new")
        c.Case.assigned_to.__eq__.assert_called_with(actor.id)
        c.Case.organization_id.__eq__.assert_called_with(actor.organization_id)
        c.list_cases(db, actor, unassigned=True)
        c.Case.assigned_to.is_.assert_called_with(None)
        with self.assertRaises(AppError):
            c.list_cases(db, actor, assigned_to=actor.id, unassigned=True)
        case = NS(id=self.case, assigned_to=None, status="new", priority="p3", severity="low")
        db.get.return_value = case
        db.scalar.return_value = actor
        evidence = {"event_time": self.now, "id": uuid4(), "event_type": "login"}
        data = dict(
            history=[dict(created_at=self.now + timedelta(seconds=1))],
            comments=[],
            detections=[dict(id=uuid4(), events=[evidence])],
            response_simulations=[],
        )
        with patch.object(c, "get_case", return_value=data):
            c.patch_case(
                self.case,
                c.CasePatch(assigned_to=actor.id, status="investigating"),
                db,
                actor,
                None,
            )
            self.assertEqual((case.status, case.assigned_to), ("investigating", actor.id))
            self.assertEqual(self.audit.call_args_list[0].kwargs["action"], "case.assignment")
            db.scalars.return_value = [
                NS(
                    id=uuid4(),
                    created_at=self.now + timedelta(seconds=2),
                    actor_id=actor.id,
                    action="case.assignment",
                    details={"assigned_to": str(actor.id)},
                )
            ]
            rows = c.timeline(self.case, db, actor)
            self.assertEqual([r["kind"] for r in rows], ["evidence", "status", "assignment"])
            self.assertEqual(rows[0]["event_id"], evidence["id"])
            self.assertEqual(rows[0]["detection_id"], data["detections"][0]["id"])

    def test_private_queries(self):
        s, actor = self.s, self.actor
        with closing(sqlite3.connect(":memory:")) as conn:
            conn.execute(
                "CREATE TABLE saved_event_searches(id PRIMARY KEY,"
                " organization_id, owner_id, name, criteria, shared)"
            )
            db = NS(
                execute=conn.execute,
                commit=conn.commit,
                scalar=lambda sql, params: next(conn.execute(sql, params), (None,))[0],
            )
            for name in ("B", "A"):
                key = s.save_search(s.SavedSearch(name=name, criteria={"host": "demo"}), db, actor)[
                    "id"
                ]
            result = s.saved_searches(db, actor, 2, 1)
            self.assertEqual((result["total"], result["items"][0]["name"]), (2, "B"))
            for foreign in (
                NS(id=actor.id, organization_id=uuid4()),
                NS(id=uuid4(), organization_id=actor.organization_id),
            ):
                self.assertEqual(s.saved_searches(db, foreign)["total"], 0)
                for action in (s.run_saved_search, s.delete_saved_search):
                    with self.assertRaises(AppError):
                        action(key, db, foreign)
            with patch.object(s, "search") as run:
                s.run_saved_search(key, db, actor, 3, 5)
                run.assert_called_once_with(s.EventSearch(host="demo"), db, actor, 3, 5)
            peer = NS(id=uuid4(), organization_id=actor.organization_id)
            shared = s.save_search(
                s.SavedSearch(name="C", criteria={"host": "demo"}, shared=True), db, actor
            )["id"]
            row = s.saved_searches(db, peer)["items"][0]
            self.assertTrue(row["shared"])
            self.assertFalse(row["owned"])
            with patch.object(s, "search") as run:
                s.run_saved_search(shared, db, peer)
                self.assertIs(run.call_args.args[2], peer)
            with self.assertRaises(AppError):
                s.delete_saved_search(shared, db, peer)
            with self.assertRaises(AppError):
                s.run_saved_search(shared, db, NS(id=actor.id, organization_id=uuid4()))
            s.delete_saved_search(shared, db, actor)
            s.delete_saved_search(key, db, actor)
            self.assertEqual(s.saved_searches(db, actor)["total"], 1)
            with self.assertRaises(ValueError):
                s.EventSearch(organization_id=uuid4())

    def test_proposal_approval_simulation_and_rollback(self):
        c, db, actor = self.c, self.db, self.actor
        db.scalar.return_value = NS(id=self.case)
        c.ResponseSimulation.side_effect = lambda **kw: NS(id=uuid4(), **kw)
        with patch.object(c, "_response_simulation", side_effect=lambda item: item):
            item = c.propose_response_simulation(
                self.case,
                c.ResponseSimulationIn(
                    action_type="simulate_host_isolation", target="demo", rationale="synthetic test"
                ),
                db,
                actor,
                None,
            )
            db.scalar.return_value = item
            with self.assertRaises(AppError) as denied:
                c.approve_response_simulation(self.case, item.id, db, actor, None)
            self.assertEqual(denied.exception.status_code, 403)
            admin = NS(id=uuid4(), organization_id=actor.organization_id)
            args = self.case, item.id, db, admin
            c.approve_response_simulation(*args, None)
            c.simulate_response(*args, None)
            self.assertEqual(item.status, "simulated")
            self.assertEqual(
                self.audit.call_args.kwargs["details"]["execution"], "none; audit record only"
            )
            request = NS(scope={"route": NS(path="/rollback")})
            c.end_simulation(*args, request)
            self.assertEqual((item.status, item.simulated_by), ("rolled_back", admin.id))
            with self.assertRaises(AppError):
                c.end_simulation(*args, request)
            c.notify_block_event.assert_not_called()

    def test_expiry_cancel_and_sensor_exclusion(self):
        c, db, actor = self.c, self.db, self.actor
        item = NS(
            id=uuid4(),
            case_id=self.case,
            status="approved",
            approved_by=actor.id,
            requested_by=uuid4(),
            action_type="simulate_account_disable",
            expires_at=self.now,
        )
        db.scalar.return_value = item
        args = self.case, item.id, db, actor, NS(scope={"route": NS(path="/cancel")})
        with self.assertRaises(AppError):
            c.simulate_response(*args)
        self.assertEqual(item.status, "expired")
        item.status = "proposed"
        item.expires_at += timedelta(days=1)
        with patch.object(c, "_response_simulation"):
            c.end_simulation(*args)
        self.assertEqual(item.status, "cancelled")
        item.action_type, item.status = "block_source_ip", "approved"
        with self.assertRaises(AppError):
            c.end_simulation(*args)
        self.assertEqual(item.status, "approved")
