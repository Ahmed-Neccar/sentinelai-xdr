"""Binary synthetic holdout diagnostics. This module never loads or fits a model."""


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def binary_metrics(rows: list[dict], predictions: list[int]) -> dict:
    """Score the entire holdout or withhold metrics. Never drop ambiguous rows."""
    if len(rows) != len(predictions) or any(
        type(p) is not int or p not in (0, 1) for p in predictions
    ):
        raise ValueError("Expected exactly one binary prediction per entity")
    labels = [row.get("label") for row in rows]
    missing = sum(type(y) not in (int, bool) or y not in (0, 1) for y in labels)
    if not rows or missing:
        return {
            "status": "unavailable",
            "unlabelled_entities": missing,
            "precision": None,
            "recall": None,
            "f1": None,
            "fpr": None,
            "fnr": None,
            "confusion_matrix": None,
            "note": "Missing, ambiguous or non-binary labels. No performance estimate.",
        }
    tp = sum(p for p, y in zip(predictions, labels, strict=True) if y)
    fp = sum(predictions) - tp
    fn = sum(labels) - tp
    tn = len(rows) - tp - fp - fn
    return {
        "status": "complete" if tp + fp and tp + fn and tn + fp else "partial",
        "unlabelled_entities": 0,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "f1": _ratio(2 * tp, 2 * tp + fp + fn),
        "fpr": _ratio(fp, fp + tn),
        "fnr": _ratio(fn, fn + tp),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "note": "Synthetic labels only. Undefined rates are null. Scores are not probabilities.",
    }
