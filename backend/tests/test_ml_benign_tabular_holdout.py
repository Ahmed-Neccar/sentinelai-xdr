# ruff: noqa: S311 - seeded synthetic test data, not cryptographic randomness
"""A learned-model smoke evaluation using generic, harmless tabular workloads.

Synthetic ordinary/atypical scheduling labels are not security-event labels.
Training and holdout use separate seeded vectors. No downloads, deployment,
attack examples, real telemetry, or serialized model artifacts. This checks
the offline evaluation method, not SentinelAI's learned production model.
"""

import json
import random
from importlib.util import find_spec
from unittest import TestCase, skipUnless


def workload(rng, atypical):
    """Generic elapsed time and workload units for a fictional scheduled task."""
    if atypical:
        return (rng.uniform(2, 8), rng.uniform(30, 90), rng.uniform(0.3, 0.9))
    return (rng.uniform(1, 5), rng.uniform(10, 60), rng.uniform(0.1, 0.7))


class BenignTabularHoldoutTests(TestCase):
    @skipUnless(find_spec("sklearn") is not None, "Optional scikit-learn dependency unavailable")
    def test_learned_model_disjoint_benign_holdout(self):
        import sklearn
        from sklearn.ensemble import IsolationForest

        train_seed, holdout_seed = 20270102, 20270103
        training_rng, holdout_rng = random.Random(train_seed), random.Random(holdout_seed)
        training = [workload(training_rng, False) for _ in range(240)]
        holdout = [
            (workload(holdout_rng, label), label)
            for label in [False] * 60 + [True] * 60
        ]
        holdout_rng.shuffle(holdout)
        test_rows = [vector for vector, _ in holdout]
        self.assertEqual(len(set(training)), 240)
        self.assertEqual(len(set(test_rows)), 120)
        self.assertFalse(set(training) & set(test_rows))

        # Freeze settings before fitting. Use the existing laboratory evaluator's
        # Isolation Forest defaults, but deliberately do not use its attack data.
        model = IsolationForest(
            n_estimators=100, contamination=0.15, random_state=42, n_jobs=1
        )
        model.fit(training)
        predictions = model.predict(test_rows)
        self.assertEqual(len(predictions), len(holdout))
        counts = dict(tp=0, fp=0, fn=0, tn=0)
        for (_, label), prediction in zip(holdout, predictions, strict=True):
            self.assertIn(int(prediction), (-1, 1))
            flagged = prediction == -1
            key = ("tp" if flagged else "fn") if label else ("fp" if flagged else "tn")
            counts[key] += 1
        positives = counts["tp"] + counts["fn"]
        negatives = counts["fp"] + counts["tn"]
        self.assertEqual((positives, negatives), (60, 60))
        print(json.dumps({
            "source": "synthetic generic benign scheduled workloads",
            "model": "in-memory IsolationForest, generic features only",
            "sklearn": sklearn.__version__,
            "production_approved": False,
            "training_seed": train_seed,
            "holdout_seed": holdout_seed,
            "training_entities": len(training),
            "training_labels": "ordinary benign only",
            "test_entities": len(holdout),
            "positive_denominator": positives,
            "negative_denominator": negatives,
            **counts,
            "fpr": counts["fp"] / negatives,
            "fnr": counts["fn"] / positives,
            "limits": (
                "Not product model, malicious labels, or security accuracy. "
                "No tuning or model persistence."
            ),
        }, sort_keys=True))
