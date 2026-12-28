"""Opt-in real broker/quota rehearsal; only a disposable loopback Redis DB 15."""

import asyncio
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import pytest
from app.api.v1 import ingest
from app.core import ai_providers, scale
from app.core.config import settings
from app.ingestion import service
from app.models import AuditLog, DataSource, IngestionJob, SecurityEvent
from app.workers import tasks, watch
from app.workers.celery_app import celery_app
from app.workers.upload_dispatch import reconcile_upload_dispatch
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


def test_accepted_upload_lost_publish_and_worker_restart(broker, tenant, tmp_path, monkeypatch):
    """Actual Redis messages only in an isolated queue; initial broker failure is injected."""
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "job_runner", "celery")
    monkeypatch.setattr(service, "run_detection_for_job", lambda *args, **kwargs: 0)
    row = {"event_time": "2026-12-28T00:00:00Z", "event_type": "net.conn", "dedup_key": "cr03"}
    payload = json.dumps([row, row, {**row, "dedup_key": None}, {"event_type": "net.conn"}])

    def unavailable(*args):
        raise ConnectionError("Synthetic producer outage")

    monkeypatch.setattr(ingest, "enqueue_ingestion", unavailable)
    response = tenant.client.post(
        "/api/v1/ingest/upload",
        headers={**tenant.headers["analyst"], "Idempotency-Key": "redis-cr03"},
        files={"file": ("redis.json", payload, "application/json")},
    )
    assert response.status_code == 202 and response.json()["status"] == "queued"
    job_id = UUID(response.json()["id"])
    with tenant.session() as db:
        job = db.get(IngestionJob, job_id)
        assert job.dispatch_attempts == 1 and job.dispatch_due_at is not None
        due = job.dispatch_due_at
        first_path = job.stored_path
        assert first_path is not None
        audit = db.scalars(select(AuditLog).where(AuditLog.action == "ingest.upload")).one()
        audit_id = audit.id
        assert audit.target_id == str(job_id)
        assert not db.scalars(select(SecurityEvent)).all()

    queue = "ai02-cr03-" + uuid4().hex
    results = []

    def publish(key, organization):
        results.append(tasks.process_ingestion_job_task.apply_async(
            args=[str(key), str(organization)], queue=queue, retry=False
        ))

    try:
        assert reconcile_upload_dispatch(tenant.organization_id, send=publish, now=due)[
            "published"
        ] == 1
        assert broker.llen(queue) == 1
        with tenant.session() as db:
            job = db.get(IngestionJob, job_id)
            assert job.status == "queued" and job.dispatch_attempts == 2
            due = job.dispatch_due_at
            assert due is not None
        # No worker yet. Recovery lease expires and a duplicate message is delivered.
        assert reconcile_upload_dispatch(tenant.organization_id, send=publish, now=due)[
            "published"
        ] == 1
        assert broker.llen(queue) == 2
        with start_worker(
            celery_app, pool="solo", queues=[queue], perform_ping_check=False,
            shutdown_timeout=15,
        ):
            for result in results:
                result.get(timeout=30, disable_sync_subtasks=False)
                result.forget()
        assert broker.llen(queue) == 0
        with tenant.session() as db:
            job = db.get(IngestionJob, job_id)
            assert job.status == "completed" and job.dispatch_attempts == 3
            assert job.dispatch_due_at is None and job.stored_path == first_path
            assert (
                job.stats["accepted"], job.stats["duplicates"], job.stats["quarantined"]
            ) == (2, 1, 1)
            events = db.scalars(select(SecurityEvent)).all()
            assert len(events) == 2
            assert {event.ingestion_job_id for event in events} == {job_id}
            assert {event.dedup_key for event in events} == {"cr03", None}
            audit = db.scalars(select(AuditLog).where(AuditLog.action == "ingest.upload")).one()
            assert audit.id == audit_id and audit.target_id == str(job_id)
        assert len(list(tmp_path.iterdir())) == 1
        assert Path(first_path).read_text(encoding="utf8") == payload
    finally:
        broker.delete(queue)


def test_ai05_cr03_redis_accepted_message_before_ack_loss(broker, tenant, tmp_path, monkeypatch):
    """Producer actually writes a task before simulated loss of its response."""
    from test_cr03_independent_dispatch import assert_finished, payload, receipt, state, submit

    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "job_runner", "celery")
    monkeypatch.setattr(service, "run_detection_for_job", lambda *args, **kwargs: 0)
    queue = "ai05-independent-cr03-" + uuid4().hex
    dispatched = []

    def publish(key, organization):
        dispatched.append(tasks.process_ingestion_job_task.apply_async(
            args=[str(key), str(organization)], queue=queue, retry=False
        ))

    def publish_then_lose_ack(key, organization):
        publish(key, organization)
        raise ConnectionError("synthetic acknowledgement lost after enqueue")

    monkeypatch.setattr(ingest, "enqueue_ingestion", publish_then_lose_ack)
    data = payload("alpha")
    try:
        key, returned = submit(tenant, data)
        assert returned == "queued"
        before = state(tenant)
        original = receipt(before, data)
        assert before["attempts"] == 1 and before["due"] is not None
        assert before["events"] == [] and broker.llen(queue) == 1
        assert len(dispatched) == 1
        assert submit(tenant, payload("beta"), "ignored.json") == (key, "queued")
        assert state(tenant) == before and broker.llen(queue) == 1
        assert reconcile_upload_dispatch(
            tenant.organization_id, send=publish, now=before["due"]
        )["published"] == 1
        assert broker.llen(queue) == 2 and len(dispatched) == 2
        waiting = state(tenant)
        assert waiting["status"] == "queued" and waiting["attempts"] == 2
        assert receipt(waiting, data) == original and waiting["events"] == []
        with start_worker(celery_app, pool="solo", queues=[queue], perform_ping_check=False,
                          shutdown_timeout=15):
            for result in dispatched:
                result.get(timeout=30, disable_sync_subtasks=False)
                result.forget()
        assert broker.llen(queue) == 0
        finished = assert_finished(tenant, data, original, (3, 1, 1))
        assert finished["attempts"] == 2
        assert len(list(tmp_path.iterdir())) == 1
    finally:
        broker.delete(queue)
