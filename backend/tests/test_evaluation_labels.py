"""Synthetic, hand-counted examples. No training, files or network."""

import unittest

from app.detection.ml.evaluation import binary_metrics
from app.detection.ml.features import extract_entity_features
from app.detection.ml.leakage import entity_aware_split


class EvaluationLabelsTests(unittest.TestCase):
    def test_unusable_entity_labels_do_not_depend_on_arrival_order(self):
        for labels in ((1, 0), (True, None), ("0", "0"), ("benign", 0), (0, 2)):
            for order in (labels, labels[::-1]):
                with self.subTest(order=order):
                    rows = [dict(host_id="test", label=x) for x in order]
                    self.assertIsNone(extract_entity_features(rows)[0]["label"])

    def test_consistent_binary_entity_labels(self):
        for label in (True, False, 0, 1):
            rows = [dict(host_id="test", label=label)] * 3
            self.assertEqual(extract_entity_features(rows)[0]["label"], label)

    def test_split_is_stable_and_disjoint(self):
        source = [dict(entity=f"e{i:02d}") for i in reversed(range(20))]
        train, test = entity_aware_split(source + source)
        self.assertEqual([r["entity"] for r in train + test], sorted(
            r["entity"] for r in source + source
        ))
        self.assertEqual((len(train), len(test)), (28, 12))
        self.assertFalse({r["entity"] for r in train} & {r["entity"] for r in test})

    def test_invalid_fraction_is_not_silently_accepted(self):
        for ratio in (-1, 0, 1, 2, True):
            with self.assertRaises(ValueError):
                entity_aware_split([dict(entity=i) for i in range(6)], ratio)

    def test_unknown_is_never_counted_as_benign(self):
        for rows, predictions in [
            ([], []), ([{}], [1]), ([{"label": True}, {"label": None}], [1, 0]),
            ([{"label": "0"}], [1]),
        ]:
            metrics = binary_metrics(rows, predictions)
            self.assertEqual(metrics["status"], "unavailable")
            for name in ("precision", "recall", "f1", "fpr", "fnr", "confusion_matrix"):
                self.assertIsNone(metrics[name])

    def test_empty_denominators_differ_from_measured_zero(self):
        metrics = binary_metrics([{"label": False}], [0])
        self.assertIsNone(metrics["precision"])
        self.assertIsNone(metrics["recall"])
        self.assertIsNone(metrics["fnr"])
        self.assertIsNone(metrics["f1"])
        self.assertEqual(metrics["fpr"], 0)
        self.assertEqual(metrics["status"], "partial")
        metrics = binary_metrics([{"label": 1}, {"label": 0}], [0, 0])
        self.assertEqual(metrics["f1"], 0)
        self.assertEqual(metrics["fnr"], 1)
        self.assertIsNone(metrics["precision"])

    def test_hand_counted_holdout(self):
        labels = [0, 0, 0, 0, 1, 1, 1]
        metrics = binary_metrics([{"label": x} for x in labels], [0, 0, 0, 1, 0, 0, 1])
        self.assertEqual(metrics["status"], "complete")
        self.assertEqual(metrics["confusion_matrix"], [[3, 1], [2, 1]])
        self.assertEqual(metrics["precision"], 0.5)
        self.assertEqual(metrics["recall"], 1 / 3)
        self.assertEqual(metrics["f1"], 0.4)
        self.assertEqual(metrics["fpr"], 0.25)
        self.assertEqual(metrics["fnr"], 2 / 3)

    def test_rejects_invalid_outputs(self):
        for pred in ([], [0, 1], [2], [-1], [True]):
            with self.assertRaises(ValueError):
                binary_metrics([{"label": 1}], pred)
