"""Read-only, bounded offline detection explanations."""
from typing import Protocol

from app.core.permissions import READ_EVENTS, has_any

SQL = """
SELECT e.id, e.event_time, e.event_type, e.host_id, e.severity,
       d.severity AS alert_level, d.rule_id, d.detector_kind
FROM detections d
JOIN detection_evidence l ON l.detection_id=d.id AND l.organization_id=d.organization_id
JOIN security_events e ON e.id=l.event_id AND e.organization_id=d.organization_id
WHERE d.organization_id=:org AND d.id=:alert
ORDER BY e.event_time, e.id LIMIT :cap
"""


class Provider(Protocol):
    version: str
    cents_per_event: int

    def explain(self, event: dict, language: str) -> dict: ...


class Offline:
    cents_per_event = 0

    def __init__(self, version):
        self.version = version

    def explain(self, event, language):
        source = event["rule_id"] or event["detector_kind"]
        kind = event["event_type"]
        level = event["alert_level"]
        severity = event["severity"] or "?"
        urgent = self.version == "local-v2" and level.lower() in {"high", "critical"}
        if language == "tr":
            summary = f"{source} alarmı {kind} olayıyla ilişkilendirildi."
            risk = f"Alarm düzeyi {level}, bağlı olayın önem derecesi {severity}."
            if urgent:
                risk += " Yüksek alarm düzeyi nedeniyle öncelikli inceleme önerilir."
        else:
            summary = f"The {source} alert is linked to a {kind} event."
            risk = f"Alert severity is {level}, linked event severity is {severity}."
            if urgent:
                risk += " Prioritize review due to elevated alert severity."
        return dict(event_id=str(event["id"]), time=str(event["event_time"]),
                    device=event["host_id"], explanation=summary, risk=risk)


MODELS: dict[str, Provider] = {v: Offline(v) for v in ("local-v1", "local-v2")}


def report(actor, alert, fetch, language="tr", version="local-v2", limit=32, budget=0):
    if not actor.is_active or not has_any(actor.roles, READ_EVENTS):
        raise PermissionError
    if language not in ("tr", "en") or version not in MODELS or not 1 <= limit <= 32:
        raise ValueError("Unsupported configuration")
    model = MODELS[version]
    if model.cents_per_event * limit > budget:
        raise ValueError("Cost limit")
    rows = fetch(SQL, dict(org=actor.organization_id, alert=alert, cap=limit + 1))
    timeline = [model.explain(row, language) for row in rows[:limit]]
    return dict(model=version, language=language, abstained=not timeline,
                truncated=len(rows) > limit, timeline=timeline,
                cost_cents=len(timeline) * model.cents_per_event)
