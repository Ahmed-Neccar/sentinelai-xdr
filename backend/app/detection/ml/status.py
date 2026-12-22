import json
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Response

from app.api.deps import require_roles
from app.core.permissions import READ_EVENTS
from app.detection.ml.infer import shadow
from app.schemas.common import TokenUser

router = APIRouter(tags=["detections"])


@router.get("/ml/status")
def ml_status(
    actor: Annotated[TokenUser, Depends(require_roles(*READ_EVENTS))], response: Response
):
    response.headers["Cache-Control"] = "no-store"
    stats, _ = shadow([], actor.organization_id)
    try:
        report = json.loads(Path(__file__).with_name("temporal.json").read_text(encoding="utf8"))
    except (OSError, ValueError):
        report = None
    return {
        "status": "loaded" if stats["status"] == "empty" else stats["status"],
        "version": stats.get("model_version"),
        "benchmark": None if stats.get("model_version") == "lab-counts-v1" else report,
        "production_approved": False,
    }
