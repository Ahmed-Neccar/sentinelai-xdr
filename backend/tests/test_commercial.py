import sqlite3
import unittest
from unittest.mock import patch

from app.core.api_keys import identify, manage
from app.core.contract import API_PREFIX, error_body, version_headers


class Commercial(unittest.TestCase):
    def test_contract(self):
        self.assertEqual(API_PREFIX, "/api/v1")
        self.assertEqual(version_headers("/api/v1/health"), {"API-Version": "1"})
        self.assertEqual(version_headers("/api/v10/health"), {})
        self.assertEqual(error_body("forbidden", "Denied"),
                         {"error": {"code": "forbidden", "message": "Denied", "details": {}}})
        fields = {"fields": [{"location": "body.name"}]}
        self.assertEqual(error_body("validation_error", "Bad", fields)["error"]["details"], fields)

    def test_lifecycle(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        run = db.execute
        run("CREATE TABLE tenant_api_keys (id TEXT PRIMARY KEY, organization_id TEXT, "
            "digest TEXT, expires_at INTEGER, revoked BOOLEAN DEFAULT false)")
        log = []
        args = (run, lambda *event: log.append(event))
        admin = ["administrator"]
        for role in ("auditor", "analyst", "ingestion_service"):
            self.assertRaises(PermissionError, manage, *args, "A", [role], "issue")
        issued = manage(*args, "A", admin, "issue")
        key, old = issued["id"], issued["key"]
        self.assertNotIn(old, str(run("SELECT * FROM tenant_api_keys").fetchall()))
        self.assertRaises(PermissionError, identify, *args, "B", key, old)
        self.assertRaises(PermissionError, manage, *args, "B", admin, "revoke", key)
        new = manage(*args, "A", admin, "rotate", key)
        self.assertRaises(PermissionError, identify, *args, "A", key, old)
        use = (*args, "A", key, new["key"])
        self.assertEqual(identify(*use)["organization_id"], "A")
        with patch("app.core.api_keys.time.time", return_value=new["expires_at"]):
            self.assertRaises(PermissionError, identify, *use)
        manage(*args, "A", admin, "revoke", key)
        self.assertRaises(PermissionError, identify, *use)
        self.assertRaises(PermissionError, manage, *args, "A", admin, "rotate", key)
        self.assertEqual([a for a, _ in log if a != "denied"],
                         ["issue", "rotate", "identify", "revoke"])
        self.assertEqual(log.count(("denied", key)), 6)
        self.assertNotIn(old, str(log))
        self.assertNotIn(new["key"], str(log))
