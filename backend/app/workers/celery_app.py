from celery import Celery
from celery.schedules import crontab
from celery.signals import after_task_publish, heartbeat_sent

from app.core.config import settings

from .watch import pulse

celery_app = Celery(
    "sentinelai",
    broker=settings.redis_url or "redis://127.0.0.1:6379/0",
    backend=settings.redis_url or "redis://127.0.0.1:6379/0",
    include=["app.workers.tasks"],
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_default_retry_delay=10,
    task_annotations={"app.workers.tasks.process_ingestion_job_task": {"max_retries": 3}},
    beat_schedule={
        "reconcile-accepted-uploads": {
            "task": "app.workers.tasks.reconcile_upload_dispatch_task",
            "schedule": 15.0,
            "options": {"queue": "celery", "expires": 14},
        },
        "daily-expired-event-cleanup": {
            "task": "app.workers.tasks.cleanup_expired_events_task",
            "schedule": crontab(hour=2, minute=15),
            "options": {"queue": "celery"},
        },
        "poll-cloud-connectors": {
            "task": "app.workers.tasks.poll_due_cloud_connectors_task",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "celery"},
        },
        "check-system-health": {
            "task": "app.workers.tasks.check_system_health_task",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "celery"},
        },
        "push-audit-sinks": {
            "task": "app.workers.tasks.push_audit_sinks_task",
            "schedule": 60.0,
            "options": {"queue": "celery", "expires": 55},
        },
        "sweep-response-actions": {
            "task": "app.workers.tasks.sweep_response_actions_task",
            "schedule": 60.0,
            "options": {"queue": "celery", "expires": 55},
        },
        "deliver-alert-notifications": {
            "task": "app.workers.tasks.deliver_notifications_task",
            "schedule": 30.0,
            "options": {"queue": "celery", "expires": 25},
        },
    },
)


@heartbeat_sent.connect
def worker_signal(**kwargs):
    pulse("worker")


@after_task_publish.connect(sender="app.workers.tasks.deliver_notifications_task")
def scheduler_signal(**kwargs):
    pulse("scheduler")
