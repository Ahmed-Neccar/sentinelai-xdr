"""Declared internal plan policy. No signed license activation or live operation."""
import pytest
from app.core.internal_plan_policy import policy_for, violations


@pytest.mark.parametrize(
    ("name", "canonical", "sensors", "days", "ai", "webhook"),
    [
        ("Demo", "Demo/Free", 2, 7, False, False),
        ("Free", "Demo/Free", 2, 7, False, False),
        ("Starter", "Demo/Free", 2, 7, False, False),
        ("Pro", "Pro", 25, 30, True, True),
        ("Professional", "Pro", 25, 30, True, True),
        ("Enterprise", "Enterprise", None, 90, True, True),
    ],
)
def test_declared_plan_and_legacy_alias(name, canonical, sensors, days, ai, webhook):
    policy = policy_for(name)
    assert policy.name == canonical
    assert policy.sensor_limit == sensors
    assert policy.default_retention_days == days
    assert policy.ai is ai
    assert policy.webhook is webhook


@pytest.mark.parametrize(
    ("plan", "sensors", "days", "ai", "webhook", "expected"),
    [
        ("Demo/Free", 2, 7, False, False, ()),
        ("Free", 3, 8, True, True, ("sensor_limit", "retention_limit", "ai", "webhook")),
        ("Demo", 0, 7, False, True, ("webhook",)),
        ("Pro", 25, 30, True, True, ()),
        ("Professional", 26, 31, True, True, ("sensor_limit", "retention_limit")),
        ("Enterprise", 100000, 3650, True, True, ()),
        ("Enterprise", 0, 90, False, False, ()),
    ],
)
def test_policy_boundaries(plan, sensors, days, ai, webhook, expected):
    assert violations(
        plan, sensors=sensors, retention_days=days, ai=ai, webhook=webhook
    ) == expected


@pytest.mark.parametrize(
    "values",
    [
        {"sensors": -1}, {"sensors": True}, {"retention_days": 0},
        {"retention_days": True}, {"ai": 1}, {"webhook": "true"},
    ],
)
def test_invalid_inputs_rejected(values):
    defaults = dict(sensors=1, retention_days=7, ai=False, webhook=False)
    with pytest.raises(ValueError):
        violations("Free", **(defaults | values))


def test_unknown_plan_rejected():
    with pytest.raises(ValueError):
        policy_for("unknown")
