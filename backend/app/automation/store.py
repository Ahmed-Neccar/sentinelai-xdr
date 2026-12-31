"""Tenant-scoped durable history for pure simulation only."""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from uuid import UUID

from fastapi.encoders import jsonable_encoder
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.models import SystemSetting

KEY = "automation_simulation_history_v1"
MAX_BYTES = 4 * 1024 * 1024


def invalid_history() -> AppError:
    return AppError(503, "invalid_simulation_history", "Simulation history is unavailable")


class HistoryStore:
    def __init__(self, db: Session):
        self.db = db

    def _record(self, site: UUID) -> SystemSetting | None:
        if self.db.info.get("organization_id") != site:
            raise invalid_history()
        return self.db.scalar(
            select(SystemSetting).where(
                SystemSetting.organization_id == site, SystemSetting.key == KEY
            )
        )

    def read(self, site: UUID) -> list[dict]:
        from . import decode_history

        row = self._record(site)
        return decode_history(row.value) if row is not None else []

    @contextmanager
    def edit(self, site: UUID) -> Iterator[list[dict]]:
        from . import decode_history

        try:
            if self.db.info.get("organization_id") != site:
                raise invalid_history()
            self.db.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                {"key": f"automation_simulation_history:{site}"},
            )
            row = self._record(site)
            original = row.value if row is not None else {"schema": 1, "rows": []}
            rows = decode_history(original)
            yield rows
            value = jsonable_encoder({"schema": 1, "rows": rows})
            decode_history(value)
            if value != original:
                if row is None:
                    self.db.add(SystemSetting(organization_id=site, key=KEY, value=value))
                else:
                    row.value = value
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise


def checked_document(value: Any) -> list:
    if (
        not isinstance(value, dict)
        or value.keys() != {"schema", "rows"}
        or type(value["schema"]) is not int
        or value["schema"] != 1
        or not isinstance(value["rows"], list)
        or len(value["rows"]) > 100
        or len(json.dumps(value, ensure_ascii=False, allow_nan=False).encode()) > MAX_BYTES
    ):
        raise invalid_history()
    return value["rows"]
