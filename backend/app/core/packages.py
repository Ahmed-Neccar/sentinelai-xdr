import json
import os
from pathlib import Path

LIMITS = {"Starter": (1, 50), "Professional": (51, 500), "Enterprise": (500, None)}
DEFAULT = {
    "Starter": ["events", "alerts"],
    "Professional": ["events", "alerts", "cases", "connectors"],
    "Enterprise": ["events", "alerts", "cases", "connectors", "audit_export"],
}


def packages(devices, *, recommended_only=False):
    if type(devices) is not int or devices < 1:
        raise ValueError("Positive device count required")
    path = os.getenv("SENTINEL_FEATURE_MATRIX")
    matrix = json.loads(Path(path).read_text(encoding="utf8")) if path else DEFAULT
    if not isinstance(matrix, dict) or matrix.keys() != LIMITS.keys():
        raise ValueError("Invalid plan names")
    for features in matrix.values():
        if not isinstance(features, list) or any(
            not isinstance(item, str) or not item.strip() for item in features
        ):
            raise ValueError("Invalid feature list")
    eligible = {
        name: matrix[name]
        for name, (low, high) in LIMITS.items()
        if low <= devices and (high is None or devices <= high)
    }
    # Both plans are valid at 500; recommend the lower tier unless the caller
    # explicitly needs Enterprise features. Preserve the existing eligibility API.
    if recommended_only:
        name = next(iter(eligible))
        return {name: eligible[name]}
    return eligible
