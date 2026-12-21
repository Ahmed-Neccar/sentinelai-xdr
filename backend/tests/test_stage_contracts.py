from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import UUID

import pytest
from app.api.v1.event_search import EventSearch, search
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import Session


def test_saved_search_is_scoped_and_stable():
    with Session(create_engine("sqlite://")) as db:
        db.connection().exec_driver_sql(
            "create table security_events (id text, organization_id text, host_id text, "
            "event_type text, severity text, event_time datetime)"
        )
        for i in range(1, 5):
            db.connection().exec_driver_sql(
                "insert into security_events values(?, ?, 'pc_1', 'login', 'low', ?)",
                (
                    UUID(int=i).hex,
                    UUID(int=1 if i < 4 else 2).hex,
                    "2020-01-01 00:00:00.000000"
                    if i == 3
                    else datetime.now(UTC).replace(tzinfo=None).isoformat(" "),
                ),
            )
        criteria = EventSearch(host="pc_1", query="_")
        restored = EventSearch.model_validate_json(criteria.model_dump_json())
        actor = SimpleNamespace(organization_id=UUID(int=1))
        pages = [search(restored, db, actor, page=p, size=1) for p in (1, 2)]
        assert pages[0]["total"] == 2
        assert [p["items"][0]["id"].int for p in pages] == [2, 1]


@pytest.mark.parametrize(
    "bad",
    [{"organization_id": "x"}, {"range": "fixed"}, {"start": "2026-01-01"}, {"order": "random"}],
)
def test_reject_unsafe_or_ambiguous_search(bad):
    with pytest.raises(ValidationError):
        EventSearch(**bad)


def test_source_counts_preserve_unknowns():
    from app.api.v1.connectors import _counts

    assert _counts({"duplicates": 0, "accepted": 3, "secret": "hidden"}) == {
        "duplicates": 0,
        "accepted": 3,
        "quarantined": None,
    }
