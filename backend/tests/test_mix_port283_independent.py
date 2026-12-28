"""Mix independent #283: asymmetric ports and replay, isolated PostgreSQL only."""

import json

from app.core.config import settings
from app.models import SecurityEvent
from sqlalchemy import select


def test_unicode_port_fields_keep_independent_nulls_and_retry_identity(
    tenant, other_tenant, tmp_path, monkeypatch,
):
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    assert settings.job_runner == "inline"
    values = [
        ("𝟙𝟚", "+00017", None, 17),
        (" 0042 ", "५६", 42, None),
        ("߁߂", "0", None, 0),
        (65535, "65536", 65535, None),
        ("-0", 443, 0, 443),
        ("1_0", "1２", None, None),
    ]
    rows = [
        {
            "event_time": "2026-01-15T12:15:00Z",
            "event_type": "net.conn",
            "src_port": src,
            "dst_port": dst,
            "dedup_key": f"mix-port-283-{i}",
        }
        for i, (src, dst, _, _) in enumerate(values)
    ]
    expected = {
        row["dedup_key"]: (value[2], value[3])
        for row, value in zip(rows, values, strict=True)
    }
    raw = json.dumps(rows, ensure_ascii=False).encode()
    ids = []
    for org in (tenant, other_tenant):
        first_ids = None
        for accepted, duplicates in ((len(rows), 0), (0, len(rows))):
            response = org.client.post(
                "/api/v1/ingest/upload",
                headers=org.headers["administrator"],
                data={"adapter": "generic_json"},
                files={"file": ("mix-ports.json", raw, "application/json")},
            )
            assert response.status_code == 202
            job = org.client.get(
                f"/api/v1/ingest/jobs/{response.json()['id']}",
                headers=org.headers["administrator"],
            )
            assert job.status_code == 200
            assert job.json()["status"] == "completed"
            stats = job.json()["stats"]
            assert (stats["accepted"], stats["duplicates"], stats["quarantined"]) == (
                accepted, duplicates, 0,
            )
            with org.session() as db:
                stored = db.scalars(select(SecurityEvent)).all()
                assert len(stored) == len(rows)
                assert all(event.organization_id == org.organization_id for event in stored)
                actual = {event.dedup_key: (event.src_port, event.dst_port) for event in stored}
                assert actual == expected
                current_ids = {event.id for event in stored}
                if first_ids is None:
                    first_ids = current_ids
                else:
                    assert current_ids == first_ids
        ids.append(first_ids)
    assert ids[0].isdisjoint(ids[1])
    with other_tenant.session() as db:
        assert db.get(SecurityEvent, next(iter(ids[0]))) is None
