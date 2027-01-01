"""CI-only synthetic backup rehearsal. Two different GitHub-hosted jobs, no live services."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

PG = Path("/usr/lib/postgresql/16/bin")
KINDS = ("event", "upload", "finding", "case", "audit", "export")


def require(ok, error):
    if not ok:
        raise ValueError(error)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def rows(later=False, erased=False):
    records = []
    for org in ("alpha", "beta"):
        for seq in range(75 + int(later and org == "alpha")):
            if erased and org == "alpha" and seq < len(KINDS):
                continue
            records.append((org, seq, KINDS[seq % len(KINDS)], digest(f"{org}-{seq}".encode())))
    return records


def files():
    payload = {"config.json": json.dumps({"mode": "synthetic", "external": False}).encode()}
    for org in ("alpha", "beta"):
        payload[org + ".csv"] = "".join(
            f"{tenant},{seq},{key}\n" for tenant, seq, _, key in rows() if tenant == org
        ).encode()
    return payload


@contextmanager
def cluster():
    require(os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" and os.getenv("GITHUB_ACTIONS") == "true",
            "needs a clean hosted CI runner")
    with tempfile.TemporaryDirectory(prefix="p16-") as temp:
        data = Path(temp) / "data"

        def run(name, *args, stdin=None):
            return subprocess.run(
                [PG / name, *args], input=stdin, check=True, timeout=60, stdout=subprocess.PIPE,
                env={"LC_ALL": "C", "PGHOST": temp, "PGDATABASE": "postgres",
                     "PATH": "/usr/bin:/bin", "HOME": temp},
            ).stdout

        run("initdb", "-D", data, "--auth-local=peer", "--auth-host=reject", "--encoding=UTF8")

        def control(op):
            run("pg_ctl", "-D", data, "-l", Path(temp) / "postgres.log", "-w", op)

        with (data / "postgresql.conf").open("a") as f:
            f.write(f"\nlisten_addresses = ''\nunix_socket_directories = '{temp}'\n")
        control("start")
        try:
            def sql(query):
                return run("psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-c", query).decode().strip()
            require(sql("SELECT inet_server_addr() IS NULL AND current_setting('server_version_num')::int"
                        " BETWEEN 160000 AND 169999") == "t", "not a private PostgreSQL 16 cluster")
            yield sql, run, control
        finally:
            control("stop")


def insert(sql, records):
    # Only deterministic rows generated above; no external SQL or fixture IDs.
    values = ",".join(f"('{org}',{seq},'{kind}','{key}')" for org, seq, kind, key in records)
    sql("INSERT INTO offline_ledger VALUES " + values + " ON CONFLICT DO NOTHING")


def check(sql, expected):
    got = sql("SELECT org,seq,kind,content_hash FROM offline_ledger ORDER BY org,seq")
    require(got == "\n".join("|".join(map(str, r)) for r in expected), "ledger mismatch")


def apply_later(sql):
    insert(sql, [rows(True)[75]])
    sql("DELETE FROM offline_ledger WHERE org='alpha' AND seq<6")
    check(sql, rows(True, True))


def source(folder):
    folder.mkdir(mode=0o700)
    with cluster() as (sql, run, control):
        sql("CREATE TABLE offline_ledger (org text, seq integer, kind text NOT NULL,"
            " content_hash text NOT NULL, PRIMARY KEY(org,seq))")
        insert(sql, rows())
        for _ in range(3):
            control("restart")
            insert(sql, rows())
            check(sql, rows())
        checkpoint = time.time_ns()
        archive = run("pg_dump", "-Fc", "--no-owner", "--no-privileges", "-t", "offline_ledger")
        require(archive.startswith(b"PGDMP"), "empty backup")
        (folder / "lab.dump").write_bytes(archive)
        for name, data in files().items():
            (folder / name).write_bytes(data)
        apply_later(sql)
        outage = time.time_ns()
        (folder / "point.json").write_text(json.dumps(dict(
            checkpoint=checkpoint, outage=outage, revision=os.environ["GITHUB_SHA"],
            run=os.environ["GITHUB_RUN_ID"], job=os.environ["GITHUB_JOB"])))
        print("LAB PostgreSQL 16 source 150/150, restarts=3, duplicate rows=0, later edit=1, tombstones=6")


def recover(folder):
    # The separate signature check binds the artifact to this run, commit and checkout.
    point = json.loads((folder / "point.json").read_text())
    require(point["job"] == "source" and os.environ["GITHUB_JOB"] == "recover"
            and point["run"] == os.environ["GITHUB_RUN_ID"]
            and point["revision"] == os.environ["GITHUB_SHA"], "different run or revision")
    started = time.monotonic()
    with cluster() as (sql, run, _):
        run("pg_restore", "--single-transaction", "--exit-on-error", "--no-owner",
            "--no-acl", "-d", "postgres", stdin=(folder / "lab.dump").read_bytes())
        check(sql, rows())
        for name, data in files().items():
            require((folder / name).read_bytes() == data, "configuration or input mismatch")
        # Both raw CSVs are backup-point inputs. Never expose a stale copy as recovered output.
        with tempfile.TemporaryDirectory() as root:
            dest = Path(root)
            for _ in range(2):
                apply_later(sql)
            for org in ("alpha", "beta"):
                fetched = sql("SELECT org||','||seq||','||content_hash FROM offline_ledger "
                              f"WHERE org='{org}' ORDER BY seq")
                p = dest / (org + ".csv")
                p.write_text(fetched + "\n")
                require(p.read_text() == "".join(
                    f"{a},{i},{h}\n" for a, i, _, h in rows(True, True) if a == org
                ), "post-restore export mismatch")
            (dest / "config.json").write_bytes((folder / "config.json").read_bytes())
            require((dest / "config.json").read_bytes() == files()["config.json"], "settings mismatch")
        complete = time.time_ns()
        rpo = (point["outage"] - point["checkpoint"]) / 1e9
        rto = (complete - point["outage"]) / 1e9
        require(0 <= rpo <= 86400 and 0 <= rto <= 3600, "synthetic timing outside test limits")
        print(f"LAB restored=150/150, tenant rows=70+75, replay=1, deleted=6, config+CSV=3/3, "
              f"RPO={rpo:.3f}s RTO={rto:.3f}s restore={time.monotonic()-started:.3f}s")


if __name__ == "__main__":
    mode, directory = sys.argv[1:]
    require(os.getenv("GITHUB_JOB") == mode and mode in ("source", "recover"), "wrong job")
    {"source": source, "recover": recover}[mode](Path(directory))
