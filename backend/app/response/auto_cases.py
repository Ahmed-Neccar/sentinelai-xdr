"""Local case policy. No response actions are dispatched."""

import os
from uuid import UUID


def auto_case_priority(tenant: UUID | None, organization_id: UUID, severity: str) -> str | None:
    if tenant is None or tenant != organization_id:
        return None
    mode = os.getenv("SENTINEL_AUTO_CASES", "").strip().lower()
    if not mode:
        return "p3"  # Legacy Case default for every severity.
    if mode not in {"1", "true", "yes", "on"}:
        return None
    return {"critical": "p1", "high": "p2"}.get(severity)
