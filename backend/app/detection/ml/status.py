import json
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Response

from app.api.deps import require_roles
from app.core.permissions import READ_EVENTS
from app.detection.ml.infer import shadow
from app.schemas.common import TokenUser

router = APIRouter(tags=["detections"])


def _valid_benchmark(report: object) -> bool:
    """Validate the UI contract without coercing or dropping report metadata."""
    if not isinstance(report, dict):
        return False
    periods = report.get("periods")
    test = periods.get("test") if isinstance(periods, dict) else None
    entities = test.get("entities") if isinstance(test, dict) else None
    if type(entities) is not int or entities <= 0:
        return False
    methods = report.get("methods")
    if not isinstance(methods, dict) or not methods:
        return False
    for name, row in methods.items():
        if not name.strip() or not isinstance(row, dict):
            return False
        fp = row.get("fp")
        if type(fp) is not int or fp < 0:
            return False
        for metric in ("precision", "recall", "f1", "fpr"):
            value = row.get(metric)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return False
            if not 0 <= value <= 1:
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

