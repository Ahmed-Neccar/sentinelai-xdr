"""Rebuild tenant baselines from persisted events. Never cache identities across jobs."""

from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from app.detection.ml.infer import MAX_EVENTS

MAX_WINDOW = 8192
MIN_SAMPLES = 5
HISTORY = timedelta(minutes=90)
BATCH = timedelta(minutes=15)


def identities(event):
    for kind, field in (("user", "username"), ("device", "host_id")):
        value = event.get(field)
        if isinstance(value, str) and 0 < len(value) <= 255 and value.strip():
            yield kind, value


def timestamp(event):
    value = event.get("event_time")
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.astimezone(UTC)
    return None


def summarize(window, batch, tenant, now):
    """Score against strictly earlier observations, excluding every current row."""
    if not tenant or not batch:
        return {"status": "empty"}
    if len(batch) > MAX_EVENTS or len(window) > MAX_WINDOW:
        return {"status": "capacity"}
    current_ids = {e["id"] for e in batch if e.get("organization_id") == tenant}
    recent = []
    for event in batch:
        if event.get("organization_id") != tenant:
            continue
        when = timestamp(event)
        if when and now - BATCH <= when <= now:
            recent.append((when, event))
    if not recent:
        return {"status": "outside_window"}
    anchor = min(t for t, _ in recent)
    profiles = defaultdict(Counter)
    organization = Counter()
    for event in window:
        if event.get("organization_id") != tenant or event["id"] in current_ids:
            continue
        when = timestamp(event)
        if when and anchor - HISTORY <= when < anchor:
            action = event["event_type"]
            organization[action] += 1
            for key in identities(event):
                profiles[key][action] += 1

    reasons = Counter()
    cold = Counter()
    evaluated = Counter()
    for _, event in recent:
        action = event["event_type"]
        if organization.total() >= MIN_SAMPLES and action not in organization:
            reasons["new_organization_event_type"] += 1
        for key in identities(event):
            kind = key[0]
            baseline = profiles.get(key)
            if not baseline or baseline.total() < MIN_SAMPLES:
                cold[kind] += 1
                continue
            evaluated[kind] += 1
            if action not in baseline:
                reasons[f"new_{kind}_event_type"] += 1
    return {
        "status": "scored" if organization.total() >= MIN_SAMPLES else "cold_start",
        "history_events": organization.total(),
        "recent_events": len(recent),
        "cold": dict(cold),
        "evaluated": dict(evaluated),
        "reasons": dict(reasons),
    }
