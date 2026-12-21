"""Local simulation only. No dispatcher or external model."""
from app.detection.ml.features import extract_entity_features


def review_evidence(events, actor, requester, decision=None):
    if actor.role not in ("analyst", "admin") or any(
        event["organization_id"] != actor.organization_id for event in events
    ):
        raise PermissionError
    if decision is not None:
        if actor.role != "admin" or actor.id == requester or not actor.human:
            raise PermissionError
        if decision not in ("approved", "rejected"):
            raise ValueError
    rows = extract_entity_features(events)
    return {
        "status": decision or "proposed",
        "evidence": [
            {"entity": "[masked]", "features": row["features"], "event_ids": row["event_ids"]}
            for row in rows
        ],
    }
