from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from app.response.auto_cases import auto_case_priority


class AutoCasePolicyTests(TestCase):
    @patch.dict("os.environ", {}, clear=True)
    def test_legacy_default_and_empty_compose_value(self):
        tenant = uuid4()
        for env in ({}, {"SENTINEL_AUTO_CASES": ""}):
            with patch.dict("os.environ", env):
                for severity in ("critical", "high", "medium", "low", "informational"):
                    self.assertEqual(auto_case_priority(tenant, tenant, severity), "p3")
                self.assertIsNone(auto_case_priority(None, tenant, "high"))
                self.assertIsNone(auto_case_priority(uuid4(), tenant, "high"))

    def test_disabled_or_invalid(self):
        tenant = uuid4()
        for flag in ("false", "0", "unexpected"):
            with patch.dict("os.environ", SENTINEL_AUTO_CASES=flag):
                self.assertIsNone(auto_case_priority(tenant, tenant, "critical"))

    @patch.dict("os.environ", SENTINEL_AUTO_CASES="true")
    def test_high_risk_only(self):
        tenant = uuid4()
        self.assertEqual(auto_case_priority(tenant, tenant, "critical"), "p1")
        self.assertEqual(auto_case_priority(tenant, tenant, "high"), "p2")
        for severity in ("medium", "low", "informational", "unknown"):
            self.assertIsNone(auto_case_priority(tenant, tenant, severity))

    @patch.dict("os.environ", SENTINEL_AUTO_CASES="1")
    def test_missing_or_other_tenant(self):
        tenant = uuid4()
        self.assertIsNone(auto_case_priority(None, tenant, "critical"))
        self.assertIsNone(auto_case_priority(uuid4(), tenant, "high"))
