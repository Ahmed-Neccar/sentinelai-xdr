from datetime import datetime, timedelta, timezone

import pytest

from scripts.c4_drills import recovery_metrics


def test_synthetic_timeline():
    down = datetime(2026, 1, 1, tzinfo=timezone.utc)
    point = down - timedelta(seconds=12)
    ready = (down + timedelta(seconds=43.5)).astimezone(timezone(timedelta(hours=3)))
    assert recovery_metrics("a", "b", point, down, ready) == {"rpo_s": 12, "rto_s": 43.5}
    for target, first, last in [(" A ", point, ready), ("b", ready, ready),
                                ("b", point, point), ("b", point.replace(tzinfo=None), ready)]:
        with pytest.raises(ValueError):
            recovery_metrics("a", target, first, down, last)
