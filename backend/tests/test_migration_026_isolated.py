"""025/026 rehearsal. Only a new socket-only cluster in GitHub-hosted CI."""

import os
import subprocess  # noqa: S404
import time
from concurrent.futures import ThreadPoolExecutor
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


@pytest.mark.parametrize("commit_writer", [True, False])
def test_mix_downgrade_waits_for_inflight_sharing_write(lab, commit_writer):
    """A concurrent committed share must survive; an aborted share must not block downgrade."""
    cfg, engine = lab
    rows = seed(engine)
    command.upgrade(cfg, "026")
    org = rows[1][0]
    with ThreadPoolExecutor(max_workers=1) as pool:
        with engine.connect() as writer:
            tx = writer.begin()
            try:
                writer.execute(text("SELECT set_config('app.current_organization_id', :org, true)"),
                               {"org": str(org)})
                assert writer.execute(text(
                    "UPDATE saved_event_searches SET shared=true"
                )).rowcount == 1
                future = pool.submit(command.downgrade, cfg, "025")
                # Observe the actual waiter, not an arbitrary timing delay.
                deadline = time.monotonic() + 20
                with engine.connect() as observer:
                    while time.monotonic() < deadline:
                        waiting = observer.scalar(text(
                            "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_class c "
                            "ON c.oid=l.relation WHERE c.relname='saved_event_searches' "
                            "AND l.mode='AccessExclusiveLock' AND NOT l.granted)"
                        ))
                        if waiting:
                            break
                        assert not future.done()
                        time.sleep(0.05)
                    else:
                        pytest.fail("Downgrade did not wait for the uncommitted writer")
                assert not future.done()
                if commit_writer:
                    tx.commit()
                else:
                    tx.rollback()
            finally:
                if tx.is_active:
                    tx.rollback()
        if commit_writer:
            with pytest.raises(DBAPIError, match=DENIAL) as err:
                future.result(timeout=30)
            assert err.value.orig.sqlstate == "P0001"
            verify(engine, rows, "026", org)
        else:
            future.result(timeout=30)
            verify(engine, rows, "025")
            command.upgrade(cfg, "026")
            verify(engine, rows, "026")
