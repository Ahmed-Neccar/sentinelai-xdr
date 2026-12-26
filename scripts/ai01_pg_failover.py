"""Synthetic single-host PostgreSQL streaming-replication and promotion rehearsal.

Requires PostgreSQL 16 client/server tools on PATH and psycopg. Never points at an
existing cluster; creates two disposable data directories and loopback listeners.
"""

import argparse
import os
import secrets
import socket
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

import psycopg


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    argparse.ArgumentParser(
        description="Disposable single-host PostgreSQL failover rehearsal.",
        epilog="Requires PostgreSQL 16 initdb, pg_ctl and pg_basebackup on PATH; no deployed DB.",
    ).parse_args()
    with TemporaryDirectory(prefix="sentinel-ha-") as directory:
        root = Path(directory)
        primary, replica = root / "primary", root / "replica"
        secret = secrets.token_hex(24)
        pw = root / "password"
        pw.write_text(secret)
        subprocess.run(["initdb", "-D", primary, "-U", "lab", "-A", "scram-sha-256",
                        "--pwfile", pw], check=True, stdout=subprocess.DEVNULL)
        pw.unlink()
        pport, rport = free_port(), free_port()
        while pport == rport:
            rport = free_port()
        env = os.environ | {"PGPASSWORD": secret}
        started = []

        def ctl(path, *args):
            subprocess.run(["pg_ctl", "-D", path, "-w", *args], check=True,
                           stdout=subprocess.DEVNULL)

        def connect(port):
            return psycopg.connect(host="127.0.0.1", port=port, user="lab",
                                   password=secret, dbname="postgres", autocommit=True)

        try:
            ctl(primary, "-l", root / "primary.log", "-o",
                f"-h 127.0.0.1 -p {pport} -k ''", "start")
            started.append(primary)
            with connect(pport) as db:
                db.execute("CREATE TABLE probe (id integer PRIMARY KEY)")
                db.execute("INSERT INTO probe VALUES (1)")
            subprocess.run(["pg_basebackup", "-h", "127.0.0.1", "-p", str(pport),
                            "-U", "lab", "-D", replica, "-R", "-X", "stream", "-c", "fast"],
                           env=env, check=True)
            ctl(replica, "-l", root / "replica.log", "-o",
                f"-h 127.0.0.1 -p {rport} -k ''", "start")
            started.append(replica)
            with connect(pport) as db:
                db.execute("INSERT INTO probe VALUES (2)")
            deadline = monotonic() + 15
            while True:
                with connect(rport) as db:
                    assert db.execute("SELECT pg_is_in_recovery()").fetchone() == (True,)
                    if db.execute("SELECT id FROM probe ORDER BY id").fetchall() == [(1,), (2,)]:
                        break
                if monotonic() > deadline:
                    raise RuntimeError("Replica did not replay the committed probe")
                sleep(0.2)
            ctl(primary, "stop", "-m", "fast")
            started.remove(primary)
            before = monotonic()
            ctl(replica, "promote")
            with connect(rport) as db:
                assert db.execute("SELECT pg_is_in_recovery()").fetchone() == (False,)
                db.execute("INSERT INTO probe VALUES (3)")
                assert db.execute("SELECT id FROM probe ORDER BY id").fetchall() == [(1,), (2,), (3,)]
            print("PASS: 2/2 pre-promotion IDs, new write after promotion; elapsed",
                  round(monotonic() - before, 3), "s; single-host manual promotion only")
        finally:
            for path in reversed(started):
                ctl(path, "stop", "-m", "fast")


if __name__ == "__main__":
    main()
