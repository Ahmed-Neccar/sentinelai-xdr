import json
import math
from datetime import datetime
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Response

from app.api.deps import require_roles
from app.core.permissions import READ_EVENTS
from app.detection.ml.infer import shadow
from app.schemas.common import TokenUser

router = APIRouter(tags=["detections"])


def _valid_temporal_provenance(
    report: dict[str, object], periods: dict[str, object], test: dict[str, object], has_tree: bool
) -> bool:
    if "vector_entities" in report:
        vectors = report["vector_entities"]
        if type(vectors) is not int or vectors != test["entities"]:
            return False
    # Count-only legacy reports make no explicit chronological claim. Once
    # period metadata is supplied, require coherent, non-overlapping evidence.
    if not (
        "supervised" in periods or "train" in periods
        or any(key in test for key in ("start", "end", "events"))
    ):
        return True
    names = (
        ("supervised", "train", "test")
        if has_tree or "supervised" in periods else ("train", "test")
    )
    previous_end: datetime | None = None
    for name in names:
        period = periods.get(name)
        if not isinstance(period, dict):
            return False
        events, entities = period.get("events"), period.get("entities")
        if (
            type(events) is not int or type(entities) is not int
            or not 0 < entities <= events <= 2**53 - 1
        ):
            return False
        start_raw, end_raw = period.get("start"), period.get("end")
        if not isinstance(start_raw, str) or not isinstance(end_raw, str):
            return False
        try:
            start, end = datetime.fromisoformat(start_raw), datetime.fromisoformat(end_raw)
            if start.tzinfo is None or end.tzinfo is None or start > end:
                return False
            if previous_end is not None and previous_end >= start:
                return False
        except (ValueError, OverflowError):
            return False
        previous_end = end
    return True


def _valid_benchmark(report: object) -> bool:
    """Validate the synthetic benchmark's evidence, not just its display shape."""
    if (
        not isinstance(report, dict)
        or report.get("source") != "synthetic"
        or report.get("production_approved") is not False
    ):
        return False
    periods = report.get("periods")
    if not isinstance(periods, dict):
        return False
    test = periods.get("test")
    if not isinstance(test, dict):
        return False
    entities = test.get("entities")
    # Counts must also be exactly representable in the JSON/JavaScript consumer.
    if type(entities) is not int or not 0 < entities <= 2**53 - 1:
        return False
    methods = report.get("methods")
    if not isinstance(methods, dict) or not methods:
        return False
    if not _valid_temporal_provenance(report, periods, test, "tree" in methods):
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

