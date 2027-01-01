import json
import os
from pathlib import Path

LIMITS = {"Starter": (1, 2), "Professional": (3, 25), "Enterprise": (26, None)}
DEFAULT = {
    "Starter": ["events", "alerts"],
    "Professional": ["events", "alerts", "cases", "connectors", "ai", "webhook"],
    "Enterprise": ["events", "alerts", "cases", "connectors", "audit_export", "ai", "webhook"],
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
    # Recommend the capacity band while preserving the existing wire names.
    if recommended_only:
        name = next(iter(eligible))
        return {name: eligible[name]}
    return eligible
