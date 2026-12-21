"""Run with python scripts/commercial_pg.py from repository root."""
import os
import secrets
import socket
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def main():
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
        subprocess.run([*ctl, "-o", f"-h 127.0.0.1 -p {port}", "start"], check=True)
        try:
            exercise(port, password, config)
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


def exercise(port, password, config):
    import psycopg

    for name, initial in [("clean", "head"), ("previous", "020")]:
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

            migrate("upgrade", initial, "025" if name == "clean" else "020")
            if name == "clean":
                baseline = schema(db)
            else:
                previous = schema(db)
                db.execute("CREATE TABLE sentinel_probe AS SELECT 42 AS value")
                for direction, revision in [("upgrade", "025"), ("downgrade", "020"), ("upgrade", "025")]:
                    migrate(direction, revision, revision)
                    assert db.execute("SELECT value FROM sentinel_probe").fetchone() == (42,)
                    actual = [row for row in schema(db) if row[0] != "sentinel_probe"]
                    assert actual == (previous if revision == "020" else baseline)
                db.execute("CREATE ROLE lab_api LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '" + password + "'")
                db.execute("GRANT USAGE ON SCHEMA public TO lab_api")
                db.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lab_api")
                db.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_api")
                runtime = url.replace("lab:", "lab_api:")
                env.update(DATABASE_URL=runtime, MFA_TEST_DATABASE_URL=runtime, TENANT_TEST_DATABASE_URL=runtime)
                env.pop("MIGRATION_DATABASE_URL")
                regressions(env)


if __name__ == "__main__":
    main()
