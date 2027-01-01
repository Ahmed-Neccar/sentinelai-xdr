# ruff: noqa: S311 - seeded synthetic test data, not cryptographic randomness
"""Seeded, benign labelled workload holdout for the deterministic lab counter.

This is not a learned model benchmark, real telemetry, or an attack dataset.
The labels are scenario labels (ordinary versus atypical scheduled work), kept
outside the input records. The overlapping workloads intentionally preclude a
claim of perfect classification. No fitting, tuning, network or artifact load.
"""

import json
import random
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from app.detection.ml import infer


class BenignHoldoutTests(TestCase):
    def test_fixed_benign_holdout_aggregate(self):
        seed = 20270101
        rng = random.Random(seed)
        tenant = UUID(int=1)
        # Freeze all labels/observations independently before scoring.
        rows = [
            (f"synthetic-{i}", label, rng.randint(low, high))
            for i, (label, low, high) in enumerate(
                [(False, 1, 30)] * 60 + [(True, 10, 40)] * 60
            )
        ]
        rng.shuffle(rows)
        counts = dict(tp=0, fp=0, fn=0, tn=0)
        with (
            patch.dict(infer.os.environ, ML_LAB_BASELINE="1"),
            patch.object(infer.settings, "ml_scoring_enabled", True),
            patch.object(infer.settings, "sentinel_env", "development"),
            patch.object(
                infer, "_evaluate", side_effect=AssertionError("No model access")
            ) as blocked,
        ):
            for entity, label, count in rows:
                events = [
                    dict(organization_id=tenant, host_id=entity, event_type="auth.success")
                    for _ in range(count)
                ]
                stats, hits = infer.shadow(events, tenant)
                self.assertEqual(stats["model_version"], "lab-counts-v1")
                self.assertEqual(stats["status"], "scored")
                self.assertEqual(stats["entities"], 1)
                self.assertEqual(stats["events"], count)
                self.assertFalse(stats["truncated"])
                flag = bool(hits)
                key = ("tp" if flag else "fn") if label else ("fp" if flag else "tn")
                counts[key] += 1
            blocked.assert_not_called()
        positives = counts["tp"] + counts["fn"]
        negatives = counts["fp"] + counts["tn"]
        self.assertEqual((positives, negatives), (60, 60))
        report = {
            "source": "synthetic benign scenario labels only",
            "model": "lab-counts-v1 deterministic reference, not a learned model",
            "production_approved": False,
            "seed": seed,
            "entities": len(rows),
            "positive_denominator": positives,
            "negative_denominator": negatives,
            **counts,
            "fpr": counts["fp"] / negatives,
            "fnr": counts["fn"] / positives,
            "limits": "No malicious labels, operational accuracy or real trained model inference.",
        }
        print(json.dumps(report, sort_keys=True))
