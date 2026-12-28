import json
import sqlite3
import unittest
from pathlib import Path

from backend.app.core import scale
from deploy.patroni_config import NODES, patroni, simulate

REPO_ROOT = Path(__file__).resolve().parents[2]


class Scale(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row

    def test_queue(self):
        db = self.db
        db.execute(
            "CREATE TABLE ingestion_jobs(id PRIMARY KEY,"
            " organization_id, stored_path, status, completed_at)"
        )
        db.executemany(
            "INSERT INTO ingestion_jobs VALUES (?,1,'file','queued',NULL)",
            [(i,) for i in range(128)],
        )
        self.assertTrue(scale.full(db.execute, 1))
        self.assertFalse(scale.full(db.execute, 2))
        db.execute("UPDATE ingestion_jobs SET status='failed' WHERE id=1")
        self.assertFalse(scale.full(db.execute, 1))
        self.assertEqual([1], [r[0] for r in db.execute(scale.FAILED, {"org": 1})])
        self.assertFalse(list(db.execute(scale.FAILED, {"org": 2})))
        self.assertEqual([10, 20, 40], list(map(scale.retry_delay, range(3))))

    def test_seek(self):
        db = self.db
        db.execute(
            "CREATE TABLE security_events(organization_id,"
            "event_time,id,event_type,host_id,severity)"
        )
        db.executemany(
            "INSERT INTO security_events VALUES (?,?,?,NULL,NULL,NULL)",
            ((i % 2, i // 17, i) for i in range(100000)),
        )
        db.execute(scale.EVENT_INDEX)
        self.assertIn(
            scale.EVENT_INDEX,
            (REPO_ROOT / "backend/alembic/versions/025_scale.py").read_text(encoding="utf-8"),
        )

        def run(sql, args):
            plan = db.execute("EXPLAIN QUERY PLAN " + sql, args).fetchone()[3]
            self.assertIn("event_seek", plan)
            return db.execute(sql, args)

        cursor = None
        ids = []
        while True:
            page = scale.event_window(run, 1, 99, cursor)
            ids.extend(row["id"] for row in page["items"])
            if not page["has_more"]:
                break
            last = page["items"][-1]
            cursor = last["event_time"], last["id"]
        self.assertEqual(ids, list(range(99999, 0, -2)))
        with self.assertRaises(ValueError):
            scale.event_window(run, 1, 101)

    def test_cluster(self):
        services = json.loads(
            (REPO_ROOT / "deploy/compose.workers.json").read_text(encoding="utf-8")
        )["services"]
        self.assertEqual(services["worker"]["deploy"]["replicas"], 3)
        self.assertEqual(services["celery-beat"]["deploy"]["replicas"], 1)
        proxy = (REPO_ROOT / "deploy/haproxy.cfg").read_text(encoding="utf-8")
        for name in NODES:
            config = patroni(name)
            self.assertIn(config["postgresql"]["connect_address"], proxy)
            self.assertTrue(config["bootstrap"]["dcs"]["synchronous_mode_strict"])
        for voters, pos, fenced, expected in [
            (NODES[1:], 10, True, "pg2"),
            (NODES[1:], 9, True, None),
            (["pg2"], 10, True, None),
            (NODES[1:], 10, False, None),
        ]:
            self.assertEqual(simulate(voters, ["pg2"], {"pg2": pos}, 10, fenced=fenced), expected)

    def test_delivery(self):
        import runpy
        import sys
        from unittest.mock import MagicMock, patch
        from uuid import uuid4

        modules = {
            name: MagicMock()
            for name in (
                "sqlalchemy",
                "sqlalchemy.dialects.postgresql",
                "sqlalchemy.orm",
                "app.core.config",
                "app.db.session",
                "app.detection.run",
                "app.ingestion.parsers",
                "app.models",
            )
        }
        db = MagicMock()
        job = db.get.return_value
        job.status = "queued"
        # The delivery fixture represents a newly queued, empty import.
        job.adapter = "generic_json"
        job.stats = {}
        job.id = uuid4()
        db.scalar.return_value = 0
        job.stored_path = "synthetic-absent-input.json"
        job.data_source_id = None
        parsers = modules["app.ingestion.parsers"]
        parsers.ADAPTERS = {"generic_json": None}
        parsers.load_records.return_value = []
        with patch.dict(sys.modules, modules), patch.object(Path, "read_bytes", return_value=b"[]"):
            process = runpy.run_path(str(REPO_ROOT / "backend/app/ingestion/service.py"))[
                "process_ingestion_job"
            ]
            args = uuid4(), uuid4(), lambda: db
            process(*args)
            self.assertEqual(job.status, "completed")
            db.begin_nested.assert_called_once()
            process(*args)
            self.assertTrue(db.get.call_args.kwargs["with_for_update"])
            parsers.load_records.assert_called_once()
            db.rollback.side_effect = lambda: setattr(job, "status", "queued")
            job.status = "queued"
            parsers.load_records.side_effect = RuntimeError()
            with self.assertRaises(RuntimeError):
                process(*args, retrying=True)
            self.assertEqual(job.status, "queued")
            with self.assertRaises(RuntimeError):
                process(*args)
            self.assertEqual(job.status, "failed")

    def test_partitions(self):
        import runpy
        import sys
        from unittest.mock import MagicMock, patch

        migration = MagicMock()
        with patch.dict(sys.modules, {"alembic": migration}):
            runpy.run_path(str(REPO_ROOT / "backend/alembic/versions/024_event_archive.py"))[
                "upgrade"
            ]()
        statements = [call.args[0] for call in migration.op.execute.call_args_list]
        for shard in range(8):
            self.assertTrue(any(f"MODULUS 8, REMAINDER {shard})" in s for s in statements))
            self.assertIn(
                f"ALTER TABLE event_archive_p{shard} FORCE ROW LEVEL SECURITY", statements
            )
