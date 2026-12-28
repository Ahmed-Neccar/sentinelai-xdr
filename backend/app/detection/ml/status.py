import json
import math
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Response

from app.api.deps import require_roles
from app.core.permissions import READ_EVENTS
from app.detection.ml.infer import shadow
from app.schemas.common import TokenUser

router = APIRouter(tags=["detections"])


def _valid_benchmark(report: object) -> bool:
    """Validate the synthetic benchmark's evidence, not just its display shape."""
    if (
        not isinstance(report, dict)
        or report.get("source") != "synthetic"
        or report.get("production_approved") is not False
    ):
        return False
    periods = report.get("periods")
    test = periods.get("test") if isinstance(periods, dict) else None
    entities = test.get("entities") if isinstance(test, dict) else None
    # Counts must also be exactly representable in the JSON/JavaScript consumer.
    if type(entities) is not int or not 0 < entities <= 2**53 - 1:
        return False
    methods = report.get("methods")
    if not isinstance(methods, dict) or not methods:
        return False
    positives: int | None = None
    for name, row in methods.items():
        if not name.strip() or not isinstance(row, dict):
            return False
        counts: list[int] = []
        for key in ("tp", "fp", "fn", "tn"):
            count = row.get(key)
            if type(count) is not int or count < 0:
                return False
            counts.append(count)
        tp, fp, fn, tn = counts
        if tp + fp + fn + tn != entities:
            return False
        actual_positive, actual_negative = tp + fn, fp + tn
        if positives is not None and positives != actual_positive:
            return False
        positives = actual_positive
        # The existing display contract requires numeric metrics. A ratio with
        # no observations in its denominator is unavailable, not a measured zero.
        if not (tp + fp and actual_positive and actual_negative):
            return False
        expected = {
            "precision": tp / (tp + fp),
            "recall": tp / actual_positive,
            "f1": 2 * tp / (2 * tp + fp + fn),
            "fpr": fp / actual_negative,
        }
        for metric, expected_value in expected.items():
            value = row.get(metric)
            if isinstance(value, bool) or not isinstance(value, int | float):
                return False
            if not 0 <= value <= 1 or not math.isclose(
                value, expected_value, rel_tol=1e-9, abs_tol=1e-12
            ):
                return False
    return True


def _benchmark():
    try:
        raw = Path(__file__).with_name("temporal.json").read_text(encoding="utf8")
        report = json.loads(raw)
        if not _valid_benchmark(report):
            return None
        # Extra metadata must also be serializable by the JSON response.
        json.dumps(report, allow_nan=False, ensure_ascii=False).encode("utf8")
        return report
    except (OSError, ValueError, RecursionError):
        return None


@router.get("/ml/status")
def ml_status(
    actor: Annotated[TokenUser, Depends(require_roles(*READ_EVENTS))], response: Response
):
    response.headers["Cache-Control"] = "no-store"
    stats, _ = shadow([], actor.organization_id)
    return {
        "status": "loaded" if stats["status"] == "empty" else stats["status"],
        "version": stats.get("model_version"),
        "benchmark": None if stats.get("model_version") == "lab-counts-v1" else _benchmark(),
        "production_approved": False,
    }

