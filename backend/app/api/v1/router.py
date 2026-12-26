from fastapi import APIRouter

from app.api.v1 import (
    advisor,
    api_keys,
    audit_sinks,
    auth,
    cases,
    connectors,
    detections,
    event_search,
    events,
    health,
    hosts,
    identity_admin,
    ingest,
    licensing,
    meta,
    notifications,
    recovery,
    scim,
    users,
)
from app.detection.ml.status import router as ml_status_router

api_router = APIRouter()
api_router.include_router(ml_status_router)
api_router.include_router(api_keys.router)
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(advisor.router)
api_router.include_router(users.router)
api_router.include_router(ingest.router)
api_router.include_router(licensing.router)
api_router.include_router(recovery.router)
api_router.include_router(connectors.router)
api_router.include_router(event_search.router)
api_router.include_router(events.router)
api_router.include_router(hosts.router)
api_router.include_router(detections.router)
api_router.include_router(cases.router)
api_router.include_router(meta.router)
api_router.include_router(notifications.router)
api_router.include_router(identity_admin.router)
api_router.include_router(scim.router)
api_router.include_router(audit_sinks.router)
