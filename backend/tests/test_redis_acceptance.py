"""Opt-in real broker/quota rehearsal; only a disposable loopback Redis DB 15."""

import asyncio
import json
import os
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit
from uuid import uuid4

import pytest
from app.core import ai_providers, scale
from app.core.config import settings
from app.models import DataSource, IngestionJob, SecurityEvent
from app.workers import tasks, watch
from app.workers.celery_app import celery_app
from celery.contrib.testing.worker import start_worker
from redis import Redis
from sqlalchemy import select

URL = os.getenv("SENTINEL_ACCEPTANCE_REDIS_URL")
pytestmark = pytest.mark.skipif(not URL, reason="Requires dedicated loopback Redis acceptance DB")


@pytest.fixture
def broker():
    assert URL
    parsed = urlsplit(URL)
    assert parsed.scheme == "redis" and parsed.hostname in ("127.0.0.1", "localhost")
    assert parsed.path == "/15" and settings.redis_url == URL
    with Redis.from_url(URL, socket_connect_timeout=1, socket_timeout=2) as client:
        assert client.ping()
        yield client


def test_shared_cloud_budget_real_redis(broker, monkeypatch):
    key = "sentinel:advisor:cloud:24h"
    monkeypatch.setenv("AI_CLOUD_CALLS_PER_24H", "3")
    broker.delete(key)

    async def contenders():
        return await asyncio.gather(*(ai_providers.reserve_cloud_call() for _ in range(10)))

    try:
        results = asyncio.run(contenders())
        assert results.count("ok") == 3
        assert results.count("budget_exhausted") == 7
        assert int(broker.get(key)) == 10
        assert 86390 <= broker.ttl(key) <= 86400
        broker.expire(key, 300)
        assert asyncio.run(ai_providers.reserve_cloud_call()) == "budget_exhausted"
        assert 290 <= broker.ttl(key) <= 300
        monkeypatch.setattr(settings, "redis_url", "redis://127.0.0.1:1/15")
        assert asyncio.run(ai_providers.reserve_cloud_call()) == "budget_unavailable"
    finally:
        broker.delete(key)


def test_redis_worker_retry_duplicate_and_watch(broker, tenant, tmp_path, monkeypatch):
    """One controlled transient failure, actual Celery retry and duplicate delivery."""
    readiness = tenant.client.get("/api/v1/ready")
    assert readiness.status_code == 200
    assert readiness.json()["redis_configured"] is True
    assert readiness.json()["redis"] is True

    folder = tmp_path / "watch"
    folder.mkdir()
    monkeypatch.setenv("SENTINEL_WATCH_DIR", str(folder))
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    path = tmp_path / "synthetic.json"
    path.write_text(
        json.dumps(
            [
                {
                    "event_time": datetime.now(UTC).isoformat(),
                    "event_type": "net.conn",
                    "dedup_key": "redis-acceptance",
                }
            ]
        ),
        encoding="utf8",
    )
    with tenant.session() as db:
        source = DataSource(name="Redis acceptance", source_type="file")
        db.add(source)
        db.flush()
        job = IngestionJob(
            data_source_id=source.id,
            original_filename=path.name,
            stored_path=str(path),
            adapter="generic_json",
        )
        db.add(job)
        db.commit()
        job_id = job.id

    calls = []
    actual = tasks.process_ingestion_job

    def flaky(*args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            raise RuntimeError("Synthetic first attempt failure")
        return actual(*args, **kwargs)

    monkeypatch.setattr(tasks, "process_ingestion_job", flaky)
    monkeypatch.setattr(scale, "retry_delay", lambda _: 0)
    queue = "ai01-acceptance-" + uuid4().hex
    scheduled = queue + "-scheduler"
    try:
        with start_worker(
            celery_app,
            pool="solo",
            queues=[queue],
            perform_ping_check=False,
            without_heartbeat=False,
            shutdown_timeout=15,
        ):
            for _ in range(2):
                result = tasks.process_ingestion_job_task.apply_async(
                    args=[str(job_id), str(tenant.organization_id)],
                    queue=queue,
                )
                result.get(timeout=30, disable_sync_subtasks=False)
                result.forget()
            assert len(calls) == 3
            # A real publish exercises the scheduler pulse signal. Never run a
            # notification task: this queue has no consumer and is discarded.
            celery_app.send_task(
                "app.workers.tasks.deliver_notifications_task",
                queue=scheduled,
                ignore_result=True,
            )
            deadline = time.monotonic() + 5
            while not (folder / "worker").exists() and time.monotonic() < deadline:
                time.sleep(0.1)
            assert (folder / "worker").exists() and (folder / "scheduler").exists()
        with tenant.session() as db:
            finished = db.get(IngestionJob, job_id)
            assert finished.status == "completed" and finished.stats["accepted"] == 1
            events = db.scalars(select(SecurityEvent)).all()
            assert len(events) == 1 and events[0].dedup_key == "redis-acceptance"
        now = max(float((folder / role).read_text()) for role in ("worker", "scheduler"))
        watch.check(folder, "synthetic-duty", now, lambda msg: watch.enqueue(folder, msg))
        assert not list(folder.glob("oncall-*"))
        watch.check(folder, "synthetic-duty", now + 91, lambda msg: watch.enqueue(folder, msg))
        delivered = [json.loads(p.read_text()) for p in folder.glob("oncall-*")]
        assert {(m["role"], m["event"]) for m in delivered} == {
            ("worker", "down"),
            ("scheduler", "down"),
        }
    finally:
        broker.delete(queue, scheduled)
