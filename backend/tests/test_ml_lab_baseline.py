from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from app.detection.ml import infer


class LabBaselineTests(TestCase):
    def setUp(self):
        self.tenant = uuid4()
        self.event = dict(organization_id=self.tenant, host_id="private", event_type="auth.failure")
        self.enterContext(patch.dict(infer.os.environ, ML_LAB_BASELINE="1"))
        self.enterContext(patch.object(infer.settings, "ml_scoring_enabled", True))
        self.enterContext(patch.object(infer.settings, "sentinel_env", "development"))
        self.artifacts = self.enterContext(patch.object(infer, "_evaluate"))

    def test_live_counts(self):
        probe, _ = infer.shadow([], self.tenant)
        self.assertEqual(probe["model_version"], "lab-counts-v1")
        self.assertEqual(probe["status"], "empty")
        foreign = dict(self.event, organization_id=uuid4())
        normal, hits = infer.shadow([self.event] * 4 + [foreign], self.tenant)
        self.assertEqual(normal["anomalies"], 0)
        self.assertEqual(hits, [])
        batch = [self.event] * 5 + [dict(self.event, host_id="other")]
        stats, hits = infer.shadow(batch, self.tenant)
        self.assertEqual(stats["status"], "scored")
        self.assertEqual(stats["entities"], 2)
        self.assertEqual(stats["anomalies"], 1)
        self.assertLess(stats["min_score"], 0)
        self.assertEqual(hits, [{"entity": "private", "score": stats["min_score"]}])
        self.assertNotIn("private", str(stats))
        self.artifacts.assert_not_called()

    def test_capacity_and_gates(self):
        stats, _ = infer.shadow([self.event] * 600, self.tenant)
        self.assertEqual(stats["events"], 512)
        self.assertTrue(stats["truncated"])
        self.assertGreaterEqual(stats["min_score"], -1)
        self.assertEqual(infer.shadow([], None)[0]["status"], "unscoped")
        with patch.object(infer.settings, "sentinel_env", "production"):
            self.assertEqual(infer.shadow([], self.tenant)[0]["status"], "disabled")
        with patch.object(infer.settings, "ml_scoring_enabled", False):
            self.assertEqual(infer.shadow([], self.tenant)[0]["status"], "disabled")
        self.artifacts.assert_not_called()
        with patch.dict(infer.os.environ, ML_LAB_BASELINE="0"):
            infer.shadow([], self.tenant)
        self.artifacts.assert_called_once_with([], self.tenant)
