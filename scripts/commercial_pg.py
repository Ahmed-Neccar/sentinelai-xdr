"""Run with python scripts/commercial_pg.py from repository root."""
import argparse
import os
import secrets
import socket
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-backend", type=Path,
                        help="backend directory of a clean previous release checkout (schema 021)")
    args = parser.parse_args()
    previous = args.previous_backend.resolve(strict=True) if args.previous_backend else None
    if previous and not (previous / "alembic.ini").is_file():
        parser.error("previous backend must contain alembic.ini")
    with TemporaryDirectory() as directory:
        data = Path(directory) / "pg"
        password = secrets.token_hex(24)
        pwfile = Path(directory) / "init"
        pwfile.write_text(password)
        subprocess.run(["initdb", "-D", data, "-U", "lab", "-A", "scram-sha-256",
                        "--pwfile", pwfile], check=True)
        pwfile.unlink()
        config = Path(directory) / "alembic.ini"
        config.write_text(Path("backend/alembic.ini").read_text().replace(
            "script_location = alembic", "script_location = backend/alembic"))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        ctl = ["pg_ctl", "-D", data, "-w"]
        subprocess.run([*ctl, "-l", str(Path(directory) / "postgres.log"),
                        "-o", f"-h 127.0.0.1 -p {port} -k ''", "start"], check=True)
        try:
            exercise(port, password, config, previous)
        finally:
            subprocess.run([*ctl, "stop", "-m", "fast"], check=True)


def schema(db):
    return db.execute("""
        SELECT table_name, column_name, udt_name, is_nullable, column_default
        FROM information_schema.columns WHERE table_schema = 'public'
        ORDER BY table_name, column_name
    """).fetchall()


def regressions(env):
    import xml.etree.ElementTree as ET

    suites = ["response_workflow_api.py::test_commercial_trace_to_ingestion",
              "commercial_access.py", "tenant_isolation_api.py", "session_security.py",
              "mfa_api_flow.py", "oidc.py", "audit_chain.py"]
    with TemporaryDirectory() as directory:
        if env.get('C4_TIMED') == '1':
            suites.append('c4_timed.py::test_timed_search')
        report = Path(directory) / "results.xml"
        subprocess.run([sys.executable, "-m", "pytest", "-q", "--junitxml", report,
                        *["backend/tests/test_" + suite for suite in suites]],
                       env=env, check=True)
        verify_report(ET.parse(report).getroot(), suites)


def verify_report(root, suites):
    cases = root.findall(".//testcase")
    for suite in suites:
        module, _, name = suite.partition(".py")
        matches = [case for case in cases
                   if "test_" + module in case.get("classname", "").split(".")
                   and (not name or case.get("name") == name[2:])]
        if not matches or any(len(case.findall("skipped")) or case.find("error") is not None
                              or case.find("failure") is not None for case in matches):
            raise RuntimeError("Incomplete regression: " + suite)


def api_probe(backend, environment):
    """Import and start the actual checked-out backend against the migrated schema."""
    subprocess.run(
        [sys.executable, "-c",
         "from app.main import app\nfrom fastapi.testclient import TestClient\n"
         "with TestClient(app) as client:\n"
         "    result=client.get('/api/v1/ready')\n"
         "    assert result.status_code == 200 and result.json()['database'] is True"],
        cwd=backend, env=environment | {"PYTHONPATH": str(backend)}, check=True,
    )


def recovery_probe(db, params, name, event, org, archived_event=None):
    """Restore through the existing encrypted backup CLI using the recovery key alone."""
    import psycopg
    from time import monotonic

    with TemporaryDirectory() as directory:
        work = Path(directory)
        env = os.environ | {"PGPASSWORD": params["password"]}
        connection = ["-h", params["host"], "-p", str(params["port"]), "-U", params["user"]]
        start = monotonic()
        subprocess.run(["pg_dump", *connection, "-Fc", "-f", work / "dump", name],
                       env=env, check=True)
        recovery = ["node", "scripts/recovery.mjs"]
        for key in ("primary", "secondary"):
            subprocess.run([*recovery, "keygen", work / key], check=True)
        subprocess.run([*recovery, "backup", work / "dump", work / "sealed",
                        work / "primary", work / "secondary"], check=True)
        (work / "primary").unlink()
        (work / "dump").unlink()
        subprocess.run([*recovery, "recover", work / "sealed", work / "restored",
                        work / "secondary"], check=True)
        with psycopg.connect(dbname="postgres", autocommit=True, **params) as catalog:
            catalog.execute("CREATE DATABASE recovered")
        subprocess.run(["pg_restore", *connection, "--no-owner", "--no-acl", "--exit-on-error",
                        "-d", "recovered", work / "restored" / "backup.zip"], env=env, check=True)
        with psycopg.connect(dbname="recovered", **params) as restored:
            assert schema(restored) == schema(db)
            assert restored.execute(
                "SELECT id::text,organization_id::text,dedup_key FROM security_events WHERE id=%s",
                (event,),
            ).fetchone() == (event, org, "migration-probe")
            if archived_event:
                assert restored.execute(
                    "SELECT id::text,organization_id::text,dedup_key FROM event_archive WHERE id=%s",
                    (archived_event,),
                ).fetchone() == (archived_event, org, "archive-probe")
        print("encrypted recovery into separate database passed", round(monotonic()-start, 3),
              "seconds (same host synthetic rehearsal, not field RTO)", flush=True)


def exercise(port, password, config, previous_backend=None):
    import psycopg

    prior = "021" if previous_backend else "020"
    for name, initial in [("clean", "head"), ("previous", prior)]:
        params = dict(host="127.0.0.1", port=port, user="lab", password=password)
        with psycopg.connect(dbname="postgres", autocommit=True, **params) as conn:
            conn.execute("CREATE DATABASE " + name)
        url = f"postgresql+psycopg://lab:{password}@127.0.0.1:{port}/{name}"
        env = dict(os.environ, DATABASE_URL=url, MIGRATION_DATABASE_URL=url,
                   PYTHONPATH=str(Path("backend").resolve()))
        with psycopg.connect(dbname=name, autocommit=True, **params) as db:
            def migrate(direction, target, expected):
                subprocess.run([sys.executable, "-m", "alembic", "-c", config,
                                direction, target], env=env, check=True)
                assert db.execute("SELECT version_num FROM alembic_version").fetchall() == [(expected,)]
                assert db.execute("SELECT to_regclass('audit_sinks') IS NOT NULL").fetchone()[0] == (expected != "020")

            if name == "previous" and previous_backend:
                # Use the actual previous source, not the candidate's migration scripts.
                subprocess.run(
                    [sys.executable, "-m", "alembic", "upgrade", "head"], cwd=previous_backend,
                    env=env | {"PYTHONPATH": str(previous_backend)}, check=True,
                )
                assert db.execute("SELECT version_num FROM alembic_version").fetchall() == [(prior,)]
            else:
                migrate("upgrade", initial, "025" if name == "clean" else prior)
            if name == "clean":
                baseline = schema(db)
            else:
                previous = schema(db)
                org, event = str(uuid4()), str(uuid4())
                db.execute("INSERT INTO organizations(id,slug,name,is_active) VALUES (%s,%s,%s,true)",
                           (org, "migration-probe", "Synthetic migration probe"))
                db.execute("""INSERT INTO security_events(id,organization_id,event_time,event_type,
                           severity,attributes,raw_payload,schema_version,dedup_key)
                           VALUES (%s,%s,now(),'net.conn','informational','{}','{}',1,'migration-probe')""",
                           (event, org))
                db.execute("CREATE ROLE lab_api LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '" + password + "'")
                runtime = url.replace("lab:", "lab_api:")
                runtime_env = dict(env, DATABASE_URL=runtime, MFA_TEST_DATABASE_URL=runtime,
                                   TENANT_TEST_DATABASE_URL=runtime)
                runtime_env.pop("MIGRATION_DATABASE_URL")
                def grant():
                    db.execute("GRANT USAGE ON SCHEMA public TO lab_api")
                    db.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lab_api")
                    db.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_api")
                grant()
                if previous_backend:
                    api_probe(previous_backend, runtime_env)
                for direction, revision in [("upgrade", "025"), ("downgrade", prior), ("upgrade", "025")]:
                    migrate(direction, revision, revision)
                    assert db.execute("SELECT id::text,organization_id::text,dedup_key FROM security_events WHERE id=%s",
                                      (event,)).fetchone() == (event, org, "migration-probe")
                    assert schema(db) == (previous if revision == prior else baseline)
                    grant()
                    if previous_backend:
                        api_probe(previous_backend if revision == prior else Path("backend").resolve(),
                                  runtime_env)
                    print("migration", direction, revision, "probe identity preserved", flush=True)
                # A full candidate can contain new cold rows not representable
                # in 021. Refuse silent deletion, recover both tables into a
                # separate database, then explicitly restore the cold probe
                # before changing schema.
                archived_event = str(uuid4())
                db.execute("""INSERT INTO event_archive(id,organization_id,event_time,ingested_at,
                           event_type,severity,attributes,raw_payload,schema_version,dedup_key)
                           VALUES (%s,%s,now(),now(),'net.conn','informational','{}','{}',1,'archive-probe')""",
                           (archived_event, org))
                refused = subprocess.run(
                    [sys.executable, "-m", "alembic", "-c", config, "downgrade", prior],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                )
                assert refused.returncode != 0 and "Archive is not empty" in refused.stdout
                assert db.execute("SELECT version_num FROM alembic_version").fetchall() == [("025",)]
                assert db.execute("SELECT relforcerowsecurity FROM pg_class "
                                  "WHERE relname='event_archive'").fetchone() == (True,)
                assert db.execute("SELECT id::text FROM event_archive WHERE id=%s",
                                  (archived_event,)).fetchone() == (archived_event,)
                print("populated archive downgrade refused atomically", flush=True)
                recovery_probe(db, params, name, event, org, archived_event)
                subprocess.run(
                    [sys.executable, "-c",
                     "from datetime import UTC,datetime\n"
                     "from uuid import UUID\n"
                     "from app.core.lifecycle import restore\n"
                     "from app.db.session import SessionLocal,set_organization_context\n"
                     "from sqlalchemy import text\n"
                     "import sys\n"
                     "with SessionLocal() as db:\n"
                     "    org,key=map(UUID,sys.argv[1:])\n"
                     "    set_organization_context(db,org)\n"
                     "    assert restore(lambda sql,args:db.execute(text(sql),args),"
                     "org,key,datetime.now(UTC),1,1)\n"
                     "    db.commit()", org, archived_event],
                    cwd=Path("backend").resolve(), env=runtime_env, check=True,
                )
                for direction, revision in [("downgrade", prior), ("upgrade", "025")]:
                    migrate(direction, revision, revision)
                    assert db.execute(
                        "SELECT id::text FROM security_events WHERE organization_id=%s ORDER BY id",
                        (org,),
                    ).fetchall() == [(key,) for key in sorted([event, archived_event])]
                    grant()
                    if previous_backend:
                        api_probe(previous_backend if revision == prior else Path("backend").resolve(),
                                  runtime_env)
                print("explicit cold restore and rollback preserved both probe IDs", flush=True)
                regressions(runtime_env)


if __name__ == "__main__":
    main()
