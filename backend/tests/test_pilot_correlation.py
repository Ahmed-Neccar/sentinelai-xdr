from datetime import UTC, datetime, timedelta

import pytest
from app.detection.builtin_rules import BUILTIN_RULES
from app.detection.evaluate import evaluate_spec
from app.detection.run import correlate_new, event_to_dict, persist_finding
from app.models import (
    AuditLog,
    Case,
    CaseDetection,
    CaseStatusHistory,
    Detection,
    DetectionEvidence,
    SecurityEvent,
)
from sqlalchemy import select


@pytest.mark.parametrize(
    ("host", "seconds", "grouped"),
    [
        ("pilot-a", 1799, True),
        ("pilot-a", 1800, True),
        ("pilot-a", 1801, False),
        ("pilot-b", 1799, False),
    ],
)
def test_pilot_case_boundaries(tenant, host, seconds, grouped, monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_AUTO_CASES", "true")
    rule = next(r for r in BUILTIN_RULES if r["rule_id"] == "windows_security_log_cleared")
    start = datetime(2026, 1, 1, tzinfo=UTC)

    def event(device, offset, source="windows.security"):
        return SecurityEvent(
            host_id=device,
            event_time=start + timedelta(seconds=offset),
            event_type="endpoint.security.log_cleared",
            attributes={"source_name": source},
        )

    with tenant.session() as db:
        first = event("pilot-a", 0)
        second = event(host, seconds)
        control = event("pilot-a", 1, "synthetic.other")
        db.add_all([first, control, second])
        db.flush()
        assert evaluate_spec(rule, [event_to_dict(control)]) == []

        expected_links = set()
        for record in (first, second):
            (finding,) = evaluate_spec(rule, [event_to_dict(record), event_to_dict(control)])
            assert finding["event_ids"] == [str(record.id)]
            detection, created = persist_finding(db, finding)
            assert created
            # Case correlation compares finding creation times, not ingestion times.
            detection.created_at = record.event_time
            db.flush()
            correlate_new(db, detection)
            db.flush()
            repeated, created = persist_finding(db, finding)
            assert not created and repeated.id == detection.id
            correlate_new(db, repeated)
            expected_links.add((detection.id, record.id))

        db.flush()
        links = db.execute(select(DetectionEvidence.detection_id, DetectionEvidence.event_id)).all()
        assert len(links) == 2 and set(links) == expected_links
        assert len(db.scalars(select(Detection.id)).all()) == 2
        memberships = db.execute(select(CaseDetection.detection_id, CaseDetection.case_id)).all()
        assert len(memberships) == 2
        assert {row.detection_id for row in memberships} == {key for key, _ in expected_links}
        assert (memberships[0].case_id == memberships[1].case_id) == grouped
        assert len(db.scalars(select(Case.id)).all()) == (1 if grouped else 2)
        cases = db.scalars(select(Case)).all()
        assert all(
            c.organization_id == tenant.organization_id and c.priority == "p2" for c in cases
        )
        assert set(db.scalars(select(CaseStatusHistory.case_id))) == {c.id for c in cases}
        audits = db.scalars(select(AuditLog).where(AuditLog.action.like("case.auto%"))).all()
        assert len(audits) == 2
        assert sum(a.action == "case.auto_create" for a in audits) == len(cases)
        assert {a.details["detection_id"] for a in audits} == {str(d) for d, _ in expected_links}
