import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("direction,target", [
    ("upgrade", "head"), ("upgrade", "020:021"), ("downgrade", "021:020")
])
def test_pg_sql(tmp_path, direction, target):
    config = tmp_path / "alembic.ini"
    config.write_text(Path("backend/alembic.ini").read_text().replace("script_location = alembic", "script_location = backend/alembic"))
    url = "postgresql+psycopg://localhost/offline"
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(config), direction, target, "--sql"],
        env=dict(os.environ, PYTHONPATH=str(Path("backend").resolve()),
                 DATABASE_URL=url, MIGRATION_DATABASE_URL=url),
        text=True, capture_output=True,
    )
    assert result.returncode == 0, result.stderr[-600:]
    sql = result.stdout
    if direction == "downgrade":
        assert "DROP TABLE audit_sinks" in sql and "SET version_num='020'" in sql
        assert sql.count("DROP TABLE") == 1
    else:
        assert "CREATE TABLE audit_sinks" in sql and "SET version_num='021'" in sql
        assert "ALTER TABLE audit_sinks FORCE ROW LEVEL SECURITY" in sql
        assert "CREATE POLICY tenant_isolation ON audit_sinks" in sql
        assert ("CREATE TABLE organizations" in sql) == (target == "head")
