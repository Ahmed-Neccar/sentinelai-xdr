"""Check liveness independently of dependencies, using no external service."""

from unittest.mock import MagicMock

import pytest
import redis
from app.api.v1 import health
from app.core.config import settings
from app.core.errors import AppError


def test_database_outage_does_not_report_ready_or_probe_redis(monkeypatch):
    probe = MagicMock()
    monkeypatch.setattr(redis, "from_url", probe)
    db = MagicMock()
    db.execute.side_effect = RuntimeError("private details")
    assert health.health()["status"] == "ok"
    with pytest.raises(AppError) as failure:
        health.ready(db)
    assert failure.value.status_code == 503
    assert failure.value.code == "not_ready"
    assert "private details" not in failure.value.message
    probe.assert_not_called()


def test_optional_redis_without_a_url_is_not_a_positive_ping(monkeypatch):
    monkeypatch.setattr(settings, "job_runner", "inline")
    monkeypatch.setattr(settings, "redis_url", None)
    result = health.ready(MagicMock())
    assert result["database"] is True and result["status"] == "ready"
    assert result["redis_configured"] is False
    assert result["redis"] is None


def test_required_broker_without_a_url_is_not_ready(monkeypatch):
    monkeypatch.setattr(settings, "job_runner", "celery")
    monkeypatch.setattr(settings, "redis_url", None)
    with pytest.raises(AppError) as failure:
        health.ready(MagicMock())
    assert failure.value.status_code == 503


@pytest.mark.parametrize("runner", ["inline", "celery"])
@pytest.mark.parametrize("reply", [True, False, None, "timeout"])
def test_dependency_result_timeout_and_cleanup(monkeypatch, runner, reply):
    monkeypatch.setattr(settings, "job_runner", runner)
    monkeypatch.setattr(settings, "redis_url", "redis://unused.invalid/15")
    factory = MagicMock()
    client = factory.return_value
    client.__enter__.return_value = client
    monkeypatch.setattr(redis, "from_url", factory)
    if reply == "timeout":
        client.ping.side_effect = redis.TimeoutError("synthetic timeout")
    else:
        client.ping.return_value = reply
    if runner == "celery" and reply is not True:
        with pytest.raises(AppError) as failure:
            health.ready(MagicMock())
        assert failure.value.status_code == 503
        assert failure.value.code == "not_ready"
    else:
        result = health.ready(MagicMock())
        assert result["status"] == "ready"
        assert result["redis"] is (reply is True)
    assert 0 < factory.call_args.kwargs["socket_connect_timeout"] <= 1
    assert 0 < factory.call_args.kwargs["socket_timeout"] <= 1
    client.ping.assert_called_once_with()
    client.__exit__.assert_called_once()
