import ast
import os
import tempfile
import unittest
from pathlib import Path

import runpy
from types import SimpleNamespace

roles = SimpleNamespace(**runpy.run_path("backend/app/core/permissions.py"))
from scripts.c4_review import pending

SHA = "a" * 40


class Review(unittest.TestCase):
    def setUp(self):
        self.packet = dict(candidate=SHA, markets=["TR"], gdpr_applies=False,
                           findings=[], inventory_complete=True)
        for key in pending(SHA, self.packet, ["TR"]):
            self.packet[key] = "synthetic-123"

    def test_access(self):
        self.assertTrue(roles.has_any(["auditor"], roles.READ_AUDIT))
        self.assertFalse(roles.has_any(["auditor"], roles.MUTATE_CASES))
        self.assertFalse(roles.has_any(["ingestion_service"], roles.READ_EVENTS))

    def test_upload_boundary(self):
        # Isolate the actual pure function from Celery and database initialization.
        tree = ast.parse(Path("backend/app/workers/tasks.py").read_text("utf8"))
        node, = [n for n in tree.body if getattr(n, "name", "") == "safe_upload_path"]
        ns = dict(Path=Path, os=os)
        exec(compile(ast.Module(body=[node], type_ignores=[]), "tasks.py", "exec"), ns)
        safe = ns["safe_upload_path"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "uploads"
            root.mkdir()
            item = root / "sample.csv"
            item.write_bytes(b"synthetic")
            self.assertIsNone(safe(root, str(root / ".." / "other.csv")))
            self.assertIsNone(safe(root, str(root)))
            safe(root, str(item)).unlink()
            self.assertFalse(item.exists())

    def test_effective_retention_bounds(self):
        lifecycle = runpy.run_path("backend/app/core/lifecycle.py")
        events = lifecycle["effective_event_retention"]
        uploads = lifecycle["effective_upload_retention"]
        for limit in (7, 30):
            with self.subTest(limit=limit):
                def cap(days):
                    return min(limit, days)

                self.assertEqual(events(5, 90, cap), (5, limit - 5))
                self.assertEqual(events(90, 60, cap), (limit, 0))
                self.assertEqual(events(2, 1, cap), (2, 1))
                self.assertEqual(uploads(90, cap), limit)
        self.assertIsNone(events(7, 2, lambda _: None))
        self.assertIsNone(uploads(7, lambda _: None))
        for invalid in (0, -1, True, 99):
            with self.assertRaises(ValueError):
                events(7, 2, lambda _: invalid)
            with self.assertRaises(ValueError):
                uploads(7, lambda _: invalid)

    def test_source_contracts(self):
        # Check the effective policy passed to sweep, independent of import order.
        module = ast.parse(Path("backend/app/workers/tasks.py").read_text("utf8"))
        imports = {item.name for node in module.body if isinstance(node, ast.ImportFrom)
                   and node.module == "app.core.lifecycle" for item in node.names}
        self.assertTrue({"effective_event_retention", "effective_upload_retention", "sweep"} <= imports)
        worker, = [node for node in module.body
                   if getattr(node, "name", None) == "cleanup_expired_events_task"]
        calls = [node for node in ast.walk(worker) if isinstance(node, ast.Call)]
        sweep, = [node for node in calls if ast.unparse(node.func) == "sweep"]
        self.assertEqual([ast.unparse(arg) for arg in sweep.args[1:]],
                         ["organization_id", "now", "days", "archive_days", "batch_size"])
        body = ast.unparse(worker)
        event_cap, = [node for node in calls if ast.unparse(node.func) == "effective_event_retention"]
        self.assertEqual(
            [ast.unparse(arg) for arg in event_cap.args],
            ["policy.get('days', settings.retention_days)", "policy.get('archive_days', 0)", "cap"],
        )
        self.assertLess(event_cap.lineno, sweep.lineno)
        for clause in ("counts = sweep(", "days, archive_days = effective",
                       "effective = effective_event_retention(", "if effective is None:",
                       "upload_retention_days = effective_upload_retention(",
                       "if upload_retention_days is None:",
                       "retention.events_deleted", "retention.uploads_deleted",
                       "set_organization_context(db, organization_id)"):
            self.assertIn(clause, body)
        lifecycle = Path("backend/app/core/lifecycle.py").read_text("utf8")
        for clause in ("cutoff=now - timedelta(days=days)",
                       "SELECT id FROM security_events WHERE organization_id=:org",
                       '"AND ingested_at<:cutoff" + suffix', "LIMIT :batch",
                       'scope = " WHERE organization_id=:org AND id IN (',
                       'run("DELETE FROM security_events" + scope, args)'):
            self.assertIn(clause, lifecycle)
        source = Path("backend/app/connectors/secrets.py").read_text("utf8")
        for clause in ("secrets.token_bytes(12)", "AESGCM(_key()).encrypt(nonce, clear, _AAD)",
                       "AESGCM(_key()).decrypt(payload[:12], payload[12:], _AAD)"):
            self.assertIn(clause, source)

    def test_retest(self):
        row = dict(id="S01", severity="critical", fix="fix-1", independent_retest="run-1",
                   verified=True, retested_sha="b" * 40)
        self.packet["findings"] = [row]
        self.assertEqual(pending(SHA, self.packet, ["TR"]), ["retest-0"])
        row["retested_sha"] = SHA
        self.assertFalse(pending(SHA, self.packet, ["TR"]))
        row.update(severity="high", verified=False)
        self.assertIn("retest-0", pending(SHA, self.packet, ["TR"]))

    def test_incomplete(self):
        self.assertIn("findings", pending(SHA, {"candidate": SHA}, ["TR"]))
        self.assertEqual(pending("b"*40, self.packet, ["TR"]), ["candidate"])

    def test_market(self):
        self.assertFalse(pending(SHA, self.packet, ["TR"]))
        del self.packet["dpa"]
        self.assertEqual(pending(SHA, self.packet, ["EU"]), ["market-scope", "dpa", "gdpr"])
        self.assertIn("market-review", pending(SHA, self.packet, ["US"]))
        self.packet["gdpr_applies"] = True
        self.assertIn("gdpr", pending(SHA, self.packet, ["TR"]))
