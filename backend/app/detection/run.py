import logging
from datetime import UTC, datetime, timedelta
from time import perf_counter_ns
from typing import Any
from uuid import UUID

from sqlalchemy import and_, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, selectinload

from app.audit.service import write_audit
from app.core.config import settings
from app.correlation.service import MatchRank, entity_keys_from_events, ranked_match
from app.detection.builtin_rules import BUILTIN_RULES
from app.detection.evaluate import EventIndex, evaluate_spec
from app.detection.ml.infer import MAX_EVENTS, shadow
from app.detection.ml.ueba import summarize
from app.models import (
    Case,
    CaseDetection,
    CaseStatusHistory,
    Detection,
    DetectionEvidence,
    DetectionRule,
    IngestionJob,
    SecurityEvent,
)
from app.notifications.service import enqueue_detection_notifications
from app.response.auto_cases import auto_case_priority


def event_to_dict(event: SecurityEvent) -> dict:
    return {
        "organization_id": getattr(event, "organization_id", None),
        "id": event.id,
        "event_time": event.event_time,
        "event_type": event.event_type,
        "src_ip": str(event.src_ip) if event.src_ip else None,
        "dst_ip": str(event.dst_ip) if event.dst_ip else None,
        "src_port": event.src_port,
        "dst_port": event.dst_port,
        "host_id": event.host_id,
        "severity": event.severity,
        "attributes": event.attributes or {},
        "username": (event.attributes or {}).get("username"),
    }


_WINDOW_COLUMNS = (
    SecurityEvent.id,
    SecurityEvent.organization_id,
    SecurityEvent.event_time,
    SecurityEvent.event_type,
    SecurityEvent.src_ip,
    SecurityEvent.dst_ip,
    SecurityEvent.src_port,
    SecurityEvent.dst_port,
    SecurityEvent.host_id,
    SecurityEvent.severity,
    SecurityEvent.attributes,
)


def window_row_to_dict(row: Any) -> dict:
    attributes = row.attributes or {}
    return {
        "organization_id": getattr(row, "organization_id", None),
        "id": row.id,
        "event_time": row.event_time,
        "event_type": row.event_type,
        "src_ip": str(row.src_ip) if row.src_ip else None,
        "dst_ip": str(row.dst_ip) if row.dst_ip else None,
        "src_port": row.src_port,
        "dst_port": row.dst_port,
        "host_id": row.host_id,
        "severity": row.severity,
        "attributes": attributes,
        "username": attributes.get("username"),
    }


def load_detection_window(
    db: Session, job_id: UUID, lookback: datetime, shadow_batch=None,
    *, include_previous_job_events: bool = False,
) -> list[dict]:
    """Load the job's events plus the look-back window as plain dicts.

    Only the columns the detectors read are selected. Loading full ORM entities
    here kept every recent event, including its raw payload, in the session for
    each ingestion job and live batch, which dominated worker memory.
    """
    # Live batches still use their inserting transaction's receipt time.
    # A retained file retry uses all originally accepted rows of that same job.
    current_batch = (
        SecurityEvent.ingestion_job_id == job_id
        if include_previous_job_events
        else and_(
            SecurityEvent.ingestion_job_id == job_id,
            SecurityEvent.ingested_at == func.now(),
        )
    )
    rows = db.execute(
        select(
            *_WINDOW_COLUMNS,
            current_batch.label("current_batch"),
        ).where(or_(SecurityEvent.event_time >= lookback, SecurityEvent.ingestion_job_id == job_id))
    )
    window = []
    for row in rows:
        event = window_row_to_dict(row)
        window.append(event)
        # One extra row lets inference report truncation without counting the rest.
        if shadow_batch is not None and len(shadow_batch) <= MAX_EVENTS and row.current_batch:
            shadow_batch.append(event)
    return window


def load_enabled_specs(db: Session) -> list[dict]:
    rules = db.scalars(select(DetectionRule).where(DetectionRule.enabled.is_(True))).all()
    specs = []
    by_id = {item["rule_id"]: item for item in BUILTIN_RULES}
    for rule in rules:
        version = next((v for v in rule.versions if v.version == rule.current_version), None)
        if version:
            spec = dict(version.spec)
            spec["rule_id"] = rule.rule_id
            spec["version"] = version.version
            spec["title"] = rule.title
            spec["severity"] = version.severity
            specs.append(spec)
        elif rule.rule_id in by_id:
            specs.append(by_id[rule.rule_id])
    return specs


def persist_finding(
    db: Session, finding: dict, detector_kind: str = "rule"
) -> tuple[Detection, bool] | None:
    incoming_evidence = dict(finding.get("evidence") or {})
    statement = (
        pg_insert(Detection)
        .values(
            fingerprint=finding["fingerprint"],
            detector_kind=detector_kind,
            rule_id=finding.get("rule_id"),
            rule_version=finding.get("rule_version"),
            model_version=finding.get("model_version"),
            title=finding["title"],
            severity=finding["severity"],
            summary=finding.get("summary") or "",
            evidence=incoming_evidence,
            mitre=finding.get("mitre") or [],
            score=finding.get("score"),
            score_kind=finding.get("score_kind"),
        )
        .on_conflict_do_nothing(index_elements=[Detection.organization_id, Detection.fingerprint])
        .returning(Detection.id)
    )
    detection_id = db.scalar(statement)
    is_new = detection_id is not None
    if detection_id is None:
        detection_id = db.scalar(
            select(Detection.id)
            .where(Detection.fingerprint == finding["fingerprint"])
            .with_for_update()
        )
        if detection_id is None:
            return None
    detection = db.get(Detection, detection_id)
    if detection is None:
        return None

    incoming_ids = list(dict.fromkeys(str(value) for value in finding.get("event_ids") or []))
    existing_evidence = dict(detection.evidence or {})
    existing_ids = existing_evidence.get("event_ids") or []
    merged_ids = list(dict.fromkeys([*(str(value) for value in existing_ids), *incoming_ids]))
    merged_evidence = {**existing_evidence, **incoming_evidence, "event_ids": merged_ids[:500]}
    for metric in ("count", "failures", "successes", "unique_dst_ports"):
        values = [
            int(evidence[metric])
            for evidence in (existing_evidence, incoming_evidence)
            if evidence.get(metric) is not None
        ]
        if values:
            merged_evidence[metric] = max(values)
    detection.evidence = merged_evidence

    def evidence_size(evidence: dict) -> int:
        return max(
            int(evidence.get("count") or 0),
            int(evidence.get("failures") or 0) + int(evidence.get("successes") or 0),
            int(evidence.get("unique_dst_ports") or 0),
            len(evidence.get("event_ids") or []),
        )

    if not is_new:
        if evidence_size(incoming_evidence) >= evidence_size(existing_evidence):
            detection.summary = finding.get("summary") or detection.summary
            detection.severity = finding.get("severity") or detection.severity
        detection.mitre = finding.get("mitre") or detection.mitre

    event_ids = list(dict.fromkeys(UUID(value) for value in incoming_ids))
    if event_ids:
        db.execute(
            pg_insert(DetectionEvidence)
            .values(
                [
                    {
                        "detection_id": detection.id,
                        "event_id": event_id,
                        "note": "Matched rule window",
                    }
                    for event_id in event_ids
                ]
            )
            .on_conflict_do_nothing(
                index_elements=[
                    DetectionEvidence.organization_id,
                    DetectionEvidence.detection_id,
                    DetectionEvidence.event_id,
                ]
            )
        )
    return detection, is_new


def correlate_new(db: Session, detection: Detection) -> None:
    tenant = db.info.get("organization_id")
    if tenant is None or tenant != detection.organization_id:
        return
    enqueue_detection_notifications(db, detection)
    priority = auto_case_priority(tenant, detection.organization_id, detection.severity)
    if priority is None:
        return
    # persist_finding owns the inserted row or locks it on fingerprint conflict.
    # Include closed cases so a retry never reverses an analyst's decision.
    if db.scalar(
        select(CaseDetection.case_id)
        .where(CaseDetection.organization_id == tenant, CaseDetection.detection_id == detection.id)
        .limit(1)
    ) is not None:
        return

    def link_case(case: Case, action: str) -> None:
        db.add(CaseDetection(organization_id=tenant, case_id=case.id, detection_id=detection.id))
        write_audit(
            db,
            actor_id=None,
            action=action,
            target_type="case",
            target_id=str(case.id),
            details={"detection_id": str(detection.id), "severity": detection.severity},
        )
        db.flush()

    payload = {
        "rule_id": detection.rule_id,
        "evidence": detection.evidence,
        "created_at": detection.created_at or datetime.now(UTC),
        "entities": entity_keys_from_events(
            db.scalars(
                select(SecurityEvent)
                .join(DetectionEvidence, DetectionEvidence.event_id == SecurityEvent.id)
                .where(
                    DetectionEvidence.organization_id == tenant,
                    SecurityEvent.organization_id == tenant,
                    DetectionEvidence.detection_id == detection.id,
                )
            ).all()
        ),
    }
    open_cases = db.scalars(
        select(Case)
        .options(
            selectinload(Case.detections)
            .selectinload(CaseDetection.detection)
            .selectinload(Detection.event_links)
            .selectinload(DetectionEvidence.event)
        )
        .where(Case.organization_id == tenant, Case.status.in_(("new", "investigating")))
    ).all()
    best: tuple[MatchRank, Case, str] | None = None
    for case in open_cases:
        if not case.detections:
            continue
        for link in case.detections:
            other = link.detection
            if other is None:
                continue
            other_entities = entity_keys_from_events(
                [evidence.event for evidence in other.event_links if evidence.event is not None]
            )
            match = ranked_match(
                payload,
                {
                    "rule_id": other.rule_id,
                    "evidence": other.evidence,
                    "created_at": other.created_at,
                    "entities": other_entities,
                },
                str(case.id),
                str(other.id),
            )
            if match and (best is None or match[0] < best[0]):
                best = match[0], case, match[1]
    if best is not None:
        _, matched_case, reason = best
        matched_case.correlation_reason = reason
        matched_case.updated_at = datetime.now(UTC)
        link_case(matched_case, "case.auto_link")
        return
    case = Case(
        organization_id=tenant,
        priority=priority,
        title=f"Investigation: {detection.title}"[:400],
        status="new",
        severity=detection.severity,
        correlation_reason=(
            "Automatically opened for a high or critical detection."
            if detection.severity in {"high", "critical"}
            else "Automatically opened by the case policy."
        ),
        correlation_evidence={"seed_detection": str(detection.id)},
    )
    db.add(case)
    db.flush()
    db.add(CaseStatusHistory(organization_id=tenant, case_id=case.id, to_status="new"))
    link_case(case, "case.auto_create")


def run_detection_for_job(
    db: Session, job_id: UUID, *, include_previous_job_events: bool = False,
) -> int:
    has_events = db.scalar(
        select(SecurityEvent.id).where(SecurityEvent.ingestion_job_id == job_id).limit(1)
    )
    if has_events is None:
        return 0
    lookback = datetime.now(UTC) - timedelta(hours=2)
    shadow_batch: list[dict] = []
    if include_previous_job_events:
        as_dicts = load_detection_window(
            db, job_id, lookback, shadow_batch, include_previous_job_events=True
        )
    else:
        as_dicts = load_detection_window(db, job_id, lookback, shadow_batch)
    created = 0
    index = EventIndex(as_dicts)
    performance = []
    for spec in load_enabled_specs(db):
        candidates = index.for_spec(spec)
        started = perf_counter_ns()
        findings = evaluate_spec(spec, candidates)
        performance.append(
            {
                "rule_id": spec["rule_id"],
                "version": spec.get("version", 1),
                "events": len(candidates),
                "matches": len(findings),
                "elapsed_ns": perf_counter_ns() - started,
            }
        )
        for finding in findings:
            persisted = persist_finding(db, finding)
            if persisted:
                detection, is_new = persisted
                if is_new:
                    correlate_new(db, detection)
                    created += 1
    # Both ingestion paths hold the job in this session. Avoid extra SQL
    # (including failed queries that would invalidate the ingestion transaction).
    try:
        tenant = db.info.get("organization_id")
        job = db.identity_map.get(db.identity_key(IngestionJob, job_id))
        if tenant and job is not None and job.organization_id == tenant:
            if performance:
                job.stats = {**(job.stats or {}), "rule_evaluation": performance}
            elif "rule_evaluation" in (job.stats or {}):
                job.stats = {**job.stats, "rule_evaluation": []}
            stats, _ = shadow(shadow_batch, tenant)
            if shadow_batch and settings.ml_scoring_enabled:
                behavior = summarize(as_dicts, shadow_batch, tenant, datetime.now(UTC))
                stats = {**stats, "ueba": behavior}
            job.stats = {**(job.stats or {}), "ml_shadow": stats}
    except Exception:
        # Optional telemetry must never prevent the event transaction committing.
        logging.getLogger(__name__).warning("ML shadow status unavailable")
    return created
