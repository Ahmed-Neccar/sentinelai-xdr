"""Declared future internal plan policy; not connected to signed license activation.

Legacy Starter and Professional wire names are recognized as policy aliases.
The existing signed-entitlement validator/catalog is deliberately unchanged:
migrating issued entitlements and integrating runtime gates need separate review.
Retention limits below are policy metadata, never a data-deletion instruction.
"""
from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class InternalPlanPolicy:
    name: str
    sensor_limit: int | None
    default_retention_days: int
    retention_limit_days: int | None
    ai: bool
    webhook: bool


_POLICIES = MappingProxyType({
    "Demo/Free": InternalPlanPolicy("Demo/Free", 2, 7, 7, False, False),
    "Pro": InternalPlanPolicy("Pro", 25, 30, 30, True, True),
    "Enterprise": InternalPlanPolicy("Enterprise", None, 90, None, True, True),
})
_ALIASES = MappingProxyType({
    "Demo": "Demo/Free",
    "Free": "Demo/Free",
    "Starter": "Demo/Free",
    "Professional": "Pro",
})


def policy_for(name: str) -> InternalPlanPolicy:
    """Resolve declared plan metadata; never issue or activate an entitlement."""
    if not isinstance(name, str):
        raise ValueError("Unknown internal plan")
    try:
        return _POLICIES[_ALIASES.get(name, name)]
    except KeyError:
        raise ValueError("Unknown internal plan") from None


def violations(
    name: str, *, sensors: int, retention_days: int, ai: bool, webhook: bool
) -> tuple[str, ...]:
    """Pure candidate policy check; callers must not treat it as an auth decision."""
    if (type(sensors) is not int or sensors < 0
            or type(retention_days) is not int or retention_days < 1
            or type(ai) is not bool or type(webhook) is not bool):
        raise ValueError("Invalid internal plan usage")
    policy = policy_for(name)
    errors = []
    if policy.sensor_limit is not None and sensors > policy.sensor_limit:
        errors.append("sensor_limit")
    if policy.retention_limit_days is not None and retention_days > policy.retention_limit_days:
        errors.append("retention_limit")
    if ai and not policy.ai:
        errors.append("ai")
    if webhook and not policy.webhook:
        errors.append("webhook")
    return tuple(errors)
