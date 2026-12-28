"""025/026 rehearsal. Only a new socket-only cluster in GitHub-hosted CI."""

import os
import subprocess  # noqa: S404
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from app.core.config import settings
from app.models import Organization, User
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.pool import NullPool

pytestmark = pytest.mark.skipif(
    os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted",
    reason="Requires a disposable GitHub-hosted runner",
)
DENIAL = "Preserve recovery requests and sharing metadata before downgrade"


@contextmanager
def cluster():
    with TemporaryDirectory(prefix="pg026-") as private:
        assert Path(private).stat().st_mode & 0o077 == 0
        directory = str(Path(private) / "socket")
        Path(directory).mkdir(mode=0o700)
        name = f"pg026-{uuid4().hex}"

        def run(tool, *args):
            subprocess.run(  # noqa: S603
                [Path("/usr/bin") / tool, *args], check=True, timeout=60,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "PGHOST": directory},
            )

        run(
            "docker", "run", "--pull=never", "--rm", "-d", "--name", name,
            "--network=none", "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{directory}:/var/run/postgresql", "-e", "PGDATA=/tmp/lab026",
            "-e", "POSTGRES_DB=lab026", "-e", "POSTGRES_USER=bootstrap",
            "-e", f"POSTGRES_PASSWORD={uuid4().hex}", "postgres:16",
            "postgres", "-c", "listen_addresses=",
        )
        try:
            for _ in range(120):
                # Ignore the temporary server used by the entrypoint during initdb.
                pid = Path(directory) / ".s.PGSQL.5432.lock"
                try:
                    ready = pid.read_text().splitlines()[:1] == ["1"]
                except FileNotFoundError:
                    ready = False
                if not ready:
                    time.sleep(0.25)
                    continue
                try:
                    with psycopg.connect(host=directory, dbname="lab026", user="bootstrap"):
                        break
                except psycopg.OperationalError:
                    time.sleep(0.25)
            else:
                pytest.fail("New offline PostgreSQL cluster did not become ready")
            yield directory, run
        finally:
            run("docker", "stop", name)


@pytest.fixture
def lab(monkeypatch):
    with cluster() as (socket, run):
        def url(role):
            return f"postgresql+psycopg://{role}@/lab026?host={socket}"

        cfg = Config()
        cfg.set_main_option("script_location", "alembic")
        monkeypatch.setattr(settings, "database_url", url("sentinel_runtime"))
        monkeypatch.setattr(settings, "migration_database_url", url("bootstrap"))
        command.upgrade(cfg, "025")
        run("psql", "-X", "-U", "bootstrap", "-d", "lab026", "-v", "ON_ERROR_STOP=1",
            "-v", f"app_password={uuid4().hex}", "-v", f"migrator_password={uuid4().hex}",
            "-f", "provision_runtime_role.sql")
        monkeypatch.setattr(settings, "migration_database_url", url("sentinel_migrator"))
        engine = create_engine(url("sentinel_runtime"), poolclass=NullPool)
        with engine.connect() as db:
            assert db.execute(text(
                "SELECT current_database(),current_user,inet_server_addr()"
            )).one() == ("lab026", "sentinel_runtime", None)
        yield cfg, engine


@contextmanager
def scoped(engine, org=None):
    with engine.begin() as db:
        if org:
            db.execute(text("SELECT set_config('app.current_organization_id', :org, true)"),
                       {"org": str(org)})
        yield db


def seed(engine):
    rows = []
    for name in ("alpha", "beta"):
        org, owner, key = uuid4(), uuid4(), uuid4()
        with scoped(engine, org) as db:
            db.execute(Organization.__table__.insert().values(id=org, slug=name, name=name))
            db.execute(User.__table__.insert().values(
                organization_id=org, id=owner, email=f"{name}@example.test",
                hashed_password=uuid4().hex,
            ))
            db.execute(text(
                "INSERT INTO saved_event_searches (organization_id,id,owner_id,name,criteria) "
                "VALUES (:org,:id,:owner,:name,:criteria)"
            ), dict(org=org, id=key, owner=owner, name=name, criteria='{"range":"24h"}'))
        rows.append((org, key, owner, name, '{"range":"24h"}'))
    return rows


def verify(engine, rows, revision, shared=None):
    with scoped(engine) as db:
        assert db.scalar(text("SELECT version_num FROM alembic_version")) == revision
        assert db.scalar(text("SELECT count(*) FROM saved_event_searches")) == 0
        assert db.scalar(text("SELECT to_regclass('recovery_jobs') IS NOT NULL")) == (
            revision == "026"
        )
        assert db.scalar(text(
            "SELECT count(*) FROM information_schema.columns WHERE table_schema='public' "
            "AND table_name='saved_event_searches' AND column_name='shared'"
        )) == int(revision == "026")
        if revision == "026":
            assert db.scalar(text("SELECT count(*) FROM recovery_jobs")) == 0
            assert db.execute(text(
                "SELECT is_nullable,column_default FROM information_schema.columns "
                "WHERE table_schema='public' AND table_name='saved_event_searches' "
                "AND column_name='shared'"
            )).one() == ("NO", "false")
            assert db.scalar(text(
                "SELECT count(*) FROM pg_class WHERE relname IN "
                "('saved_event_searches','recovery_jobs') AND relrowsecurity "
                "AND relforcerowsecurity"
            )) == 2
            assert db.scalar(text(
                "SELECT count(*) FROM pg_roles WHERE rolname IN "
                "('sentinel_runtime','sentinel_migrator') AND NOT rolsuper AND NOT rolbypassrls"
            )) == 2
    for row in rows:
        with scoped(engine, row[0]) as db:
            actual = db.execute(text(
                "SELECT organization_id,id,owner_id,name,criteria FROM saved_event_searches"
            )).one()
            assert tuple(map(str, actual)) == tuple(map(str, row))
            if revision == "026":
                assert db.scalar(text("SELECT shared FROM saved_event_searches")) is (
                    row[0] == shared
                )


def insert(db, org, **changes):
    args = dict(org=org, key=uuid4(), actor=uuid4(), reviewer=None, approved=None,
                operation="backup", backup=None)
    args.update(changes)
    db.execute(text(
        "INSERT INTO recovery_jobs "
        "(organization_id,id,requester,approver,approved_at,operation,backup_id) "
        "VALUES (:org,:key,:actor,:reviewer,:approved,:operation,:backup)"
    ), args)


def test_safe_cycle(lab):
    cfg, engine = lab
    rows = seed(engine)
    verify(engine, rows, "025")
    for _ in range(2):
        command.upgrade(cfg, "026")
        verify(engine, rows, "026")
    command.downgrade(cfg, "025")
    verify(engine, rows, "025")
    command.upgrade(cfg, "026")
    verify(engine, rows, "026")


@pytest.mark.parametrize("blocker", ["shared", "recovery"])
def test_refuse_loss(lab, blocker):
    cfg, engine = lab
    rows = seed(engine)
    command.upgrade(cfg, "026")
    org = rows[1][0]
    with scoped(engine, org) as db:
        if blocker == "shared":
            assert db.execute(text("UPDATE saved_event_searches SET shared=true")).rowcount == 1
        else:
            insert(db, org, operation="restore", backup=uuid4())
        before = db.execute(text("SELECT * FROM recovery_jobs")).all()
    with pytest.raises(DBAPIError, match=DENIAL) as exc:
        command.downgrade(cfg, "025")
    assert exc.value.orig.sqlstate == "P0001"
    # A refused downgrade must be atomic even before the next Alembic invocation.
    for repeat in (False, True):
        if repeat:
            command.upgrade(cfg, "026")
        verify(engine, rows, "026", org if blocker == "shared" else None)
        with scoped(engine, org) as db:
            assert db.execute(text("SELECT * FROM recovery_jobs")).all() == before
        with scoped(engine, rows[0][0]) as db:
            assert db.scalar(text("SELECT count(*) FROM recovery_jobs")) == 0


def test_constraints_and_scope(lab):
    from datetime import UTC, datetime

    cfg, engine = lab
    rows = seed(engine)
    command.upgrade(cfg, "026")
    a, b = (row[0] for row in rows)
    actor, reviewer, key = uuid4(), uuid4(), uuid4()
    now = datetime.now(UTC)
    with scoped(engine, a) as db:
        insert(db, a, key=key, actor=actor, reviewer=reviewer, approved=now)
    with scoped(engine, b) as db:
        insert(db, b, key=key, operation="restore", backup=uuid4())
        assert db.execute(text("SELECT organization_id,operation FROM recovery_jobs")).one() == (
            b, "restore"
        )
        assert db.execute(text(
            "UPDATE recovery_jobs SET requester=:actor WHERE organization_id=:org"
        ), dict(org=a, actor=actor)).rowcount == 0
        assert db.execute(text(
            "DELETE FROM saved_event_searches WHERE organization_id=:org"
        ), dict(org=a)).rowcount == 0
    for org in (None, b):
        with pytest.raises(DBAPIError) as exc, scoped(engine, org) as db:
            insert(db, a)
        assert exc.value.orig.sqlstate == "42501"
    for change, state in (
        (dict(key=key), "23505"),
        (dict(operation="other"), "23514"),
        (dict(operation="restore"), "23514"),
        (dict(backup=uuid4()), "23514"),
        (dict(actor=actor, reviewer=actor, approved=now), "23514"),
        (dict(reviewer=reviewer), "23514"),
        (dict(approved=now), "23514"),
        (dict(actor=None), "23502"),
    ):
        with pytest.raises(IntegrityError) as exc, scoped(engine, a) as db:
            insert(db, a, **change)
        assert exc.value.orig.sqlstate == state
    command.upgrade(cfg, "026")
    verify(engine, rows, "026")
    with scoped(engine, a) as db:
        assert db.execute(text(
            "SELECT organization_id,id,requester,approver,approved_at FROM recovery_jobs"
        )).one() == (a, key, actor, reviewer, now)


def test_027_dispatch_migration_retains_pending_receipt_on_downgrade(lab):
    cfg, engine = lab
    command.upgrade(cfg, "026")
    orgs = seed(engine)
    org, _, actor, _, _ = orgs[0]
    other = orgs[1][0]
    key = uuid4()
    # Existing rows upgrade without an automatic publish marker.
    with scoped(engine, org) as db:
        db.execute(text(
            "INSERT INTO ingestion_jobs (id,organization_id,created_by,status,original_filename,"
            "stored_path,adapter,stats) VALUES (:id,:org,:actor,'queued','fixture.json',"
            "'fixture.json','generic_json','{}')"
        ), {"id": key, "org": org, "actor": actor})
    command.upgrade(cfg, "027")
    with scoped(engine, org) as db:
        assert db.execute(text(
            "SELECT dispatch_attempts,dispatch_due_at FROM ingestion_jobs WHERE id=:id"
        ), {"id": key}).one() == (0, None)
        db.execute(text(
            "UPDATE ingestion_jobs SET dispatch_due_at=now(),dispatch_attempts=1 WHERE id=:id"
        ), {"id": key})
        before = db.execute(text(
            "SELECT id,status,stored_path,dispatch_attempts,dispatch_due_at FROM ingestion_jobs"
        )).one()
    with scoped(engine, other) as db:
        assert db.scalar(text("SELECT count(*) FROM ingestion_jobs")) == 0
    with pytest.raises(DBAPIError, match="Drain pending upload dispatch before downgrade"):
        command.downgrade(cfg, "026")
    with scoped(engine, org) as db:
        assert db.scalar(text("SELECT version_num FROM alembic_version")) == "027"
        assert db.execute(text(
            "SELECT id,status,stored_path,dispatch_attempts,dispatch_due_at FROM ingestion_jobs"
        )).one() == before
        # Only a synthetic terminal row is used for the positive downgrade.
        db.execute(text(
            "UPDATE ingestion_jobs SET status='completed',dispatch_due_at=NULL WHERE id=:id"
        ), {"id": key})
    command.downgrade(cfg, "026")
    command.upgrade(cfg, "027")
    with scoped(engine, org) as db:
        assert db.execute(text(
            "SELECT id,status,stored_path,dispatch_attempts,dispatch_due_at FROM ingestion_jobs"
        )).one() == (key, "completed", "fixture.json", 0, None)


def test_ai05_cr03_027_second_tenant_guard_and_legacy_rows(lab):
    """Legacy receipts plus pending marker in a different tenant, preserving identities."""
    cfg, engine = lab
    command.upgrade(cfg, "026")
    owners = [uuid4(), uuid4()]
    ids = [uuid4(), uuid4()]
    receipt_sql = text(
        "SELECT id,organization_id,status,original_filename,stored_path,idempotency_key,stats "
        "FROM ingestion_jobs ORDER BY id"
    )
    original = {}
    for index, (org, key) in enumerate(zip(owners, ids, strict=True)):
        with scoped(engine, org) as db:
            db.execute(Organization.__table__.insert().values(
                id=org, slug=f"cr03-independent-{index}", name="Synthetic"
            ))
            db.execute(text(
                "INSERT INTO ingestion_jobs "
                "(id,organization_id,status,original_filename,stored_path,idempotency_key,"
                "adapter,stats) VALUES (:id,:org,'queued','old.json','dummy-old.json',"
                "'same-key','generic_json','{}')"
            ), {"id": key, "org": org})
            original[org] = db.execute(receipt_sql).all()
    command.upgrade(cfg, "027")
    for org in owners:
        with scoped(engine, org) as db:
            assert db.execute(receipt_sql).all() == original[org]
            assert db.execute(text(
                "SELECT dispatch_attempts,dispatch_due_at FROM ingestion_jobs"
            )).one() == (0, None)
    pending_id = uuid4()
    with scoped(engine, owners[1]) as db:
        db.execute(text(
            "INSERT INTO ingestion_jobs "
            "(id,organization_id,status,original_filename,stored_path,idempotency_key,"
            "adapter,stats,dispatch_attempts,dispatch_due_at) "
            "VALUES (:id,:org,'queued','new.json','dummy-new.json','new-key',"
            "'generic_json','{}',2,TIMESTAMPTZ '2026-02-03 09:00:00+00')"
        ), {"id": pending_id, "org": owners[1]})
        pending = db.execute(text(
            "SELECT id,status,dispatch_attempts,dispatch_due_at FROM ingestion_jobs "
            "WHERE id=:id"
        ), {"id": pending_id}).one()
        second_before = db.execute(receipt_sql).all()
    with pytest.raises(DBAPIError, match="Drain pending upload dispatch before downgrade") as err:
        command.downgrade(cfg, "026")
    assert err.value.orig.sqlstate == "P0001"
    with scoped(engine, owners[0]) as db:
        assert db.scalar(text("SELECT version_num FROM alembic_version")) == "027"
        assert db.execute(receipt_sql).all() == original[owners[0]]
        assert db.scalar(text("SELECT to_regclass('upload_dispatch_due') IS NOT NULL"))
    with scoped(engine, owners[1]) as db:
        assert db.execute(receipt_sql).all() == second_before
        assert db.execute(text(
            "SELECT id,status,dispatch_attempts,dispatch_due_at FROM ingestion_jobs "
            "WHERE id=:id"
        ), {"id": pending_id}).one() == pending
        db.execute(text(
            "UPDATE ingestion_jobs SET status='failed',dispatch_due_at=NULL WHERE id=:id"
        ), {"id": pending_id})
        second_terminal = db.execute(receipt_sql).all()
    command.downgrade(cfg, "026")
    for org, expected in ((owners[0], original[owners[0]]), (owners[1], second_terminal)):
        with scoped(engine, org) as db:
            assert db.scalar(text("SELECT version_num FROM alembic_version")) == "026"
            assert db.execute(receipt_sql).all() == expected
            assert not db.scalar(text("SELECT to_regclass('upload_dispatch_due') IS NOT NULL"))
    command.upgrade(cfg, "027")
    for org, expected in ((owners[0], original[owners[0]]), (owners[1], second_terminal)):
        with scoped(engine, org) as db:
            assert db.execute(receipt_sql).all() == expected
            markers = db.execute(text(
                "SELECT dispatch_attempts,dispatch_due_at FROM ingestion_jobs"
            )).all()
            assert markers == [(0, None)] * len(expected)
