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

        def run(tool, *args, stdin=None, stdout=None):
            # Match archive tools to the server. Ubuntu's newer pg_restore can
            # issue settings (transaction_timeout) unavailable in PostgreSQL 16.
            if tool in {"pg_dump", "pg_restore"}:
                args = ("exec", "-i", name, tool, *args)
                tool = "docker"
            subprocess.run(  # noqa: S603
                [Path("/usr/bin") / tool, *args], check=True, timeout=60,
                stdin=stdin, stdout=stdout,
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
def lab_with_tools(monkeypatch):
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
        yield cfg, engine, run


@pytest.fixture
def lab(lab_with_tools):
    cfg, engine, _ = lab_with_tools
    return cfg, engine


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


def test_restore_separate_cluster_and_reconcile_later_write(lab_with_tools, tmp_path, monkeypatch):
    """Only local CI clusters. A consistent backup alone cannot include subsequent writes."""
    cfg, source, dump = lab_with_tools
    rows = seed(source)
    command.upgrade(cfg, "026")
    verify(source, rows, "026")
    archive = tmp_path / "synthetic.dump"
    with archive.open("xb") as out:
        dump("pg_dump", "-U", "bootstrap", "-Fc", "lab026", stdout=out)
    assert archive.stat().st_size > 0

    org, key, owner, old_name, criteria = rows[0]
    changed = [*rows]
    changed[0] = (org, key, owner, "after-backup", criteria)
    update = text(
        "UPDATE saved_event_searches SET name=:new WHERE id=:key AND name=:old"
    )
    params = {"new": changed[0][3], "key": key, "old": old_name}
    with scoped(source, org) as db:
        assert db.execute(update, params).rowcount == 1
    verify(source, changed, "026")

    started = time.monotonic()
    with cluster() as (socket, restore):
        assert socket != source.url.query["host"]
        # Roles must exist before pg_restore replays object ownership and grants.
        restore("psql", "-X", "-U", "bootstrap", "-d", "lab026", "-v", "ON_ERROR_STOP=1",
                "-v", f"app_password={uuid4().hex}", "-v", f"migrator_password={uuid4().hex}",
                "-f", "provision_runtime_role.sql")
        with archive.open("rb") as stream:
            restore("pg_restore", "-U", "bootstrap", "--exit-on-error", "--single-transaction",
                    "-d", "lab026", stdin=stream)
        target_url = source.url.update_query_dict({"host": socket})
        target = create_engine(target_url, poolclass=NullPool)
        try:
            verify(target, rows, "026")
            # Row counts and identifiers match, but the post-backup edit is absent.
            with scoped(target, org) as db:
                assert db.scalar(text("SELECT name FROM saved_event_searches")) == old_name
                assert db.execute(update, params).rowcount == 1
                assert db.execute(update, params).rowcount == 0
            verify(target, changed, "026")
            elapsed = time.monotonic() - started
            monkeypatch.setattr(
                settings, "migration_database_url",
                f"postgresql+psycopg://sentinel_migrator@/lab026?host={socket}",
            )
            command.downgrade(cfg, "025")
            verify(target, changed, "025")
            command.upgrade(cfg, "026")
            verify(target, changed, "026")
            verify(source, changed, "026")
            print(f"Synthetic database restore and reconciliation: {elapsed:.2f}s")
        finally:
            target.dispose()
