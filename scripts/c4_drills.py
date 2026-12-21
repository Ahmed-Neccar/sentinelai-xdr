"""Offline commercial readiness drills. All times except restore duration are simulated."""
import math
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.c4_load import PROFILES, normalize_generic, validate_normalized_event


def soak(days=7):
    pending, notices, delivered = [], [], set()
    peak = standby = 0
    active = "primary"
    for tick in range(days * 86400):
        phase = tick % 86400
        route = "primary" if phase < 600 or phase >= 1200 else (
            "offline" if phase < 610 else "standby")
        if route != active:
            notices.append((tick, route))
            active = route
        pending.append(tick)
        peak = max(peak, len(pending))
        if route == "offline":
            continue
        for seq in pending:
            row = normalize_generic(dict(event_time="2026-01-01T00:00:00Z",
                event_type="network", host_id="lab", src_ip="192.0.2.1",
                dedup_key=str(seq)), 1)
            result = validate_normalized_event(row, 1)
            if result:
                delivered.add(int(result["dedup_key"]))
                standby += route == "standby"
        pending.clear()
    return len(delivered), peak, standby, notices


def restore(corrupt=False):
    with TemporaryDirectory() as folder:
        path = Path(folder) / "snapshot.db"
        with closing(sqlite3.connect(":memory:")) as source:
            source.execute("create table events(t integer primary key)")
            source.executemany("insert into events values (?)", [(i,) for i in range(101)])
            source.commit()
            expected = source.execute("select t from events order by t").fetchall()
            with closing(sqlite3.connect(path)) as snapshot:
                source.backup(snapshot)
                if corrupt:
                    snapshot.execute("delete from events where t=5")
                    snapshot.commit()
            source.execute("insert into events values (115)")
            source.commit()
            outage = source.execute("select max(t) from events").fetchone()[0]
        start = time.perf_counter()
        with closing(sqlite3.connect(path)) as backup, closing(
                sqlite3.connect(Path(folder) / "target.db")) as target:
            backup.backup(target)
            rows = target.execute("select t from events order by t").fetchall()
            if rows != expected or target.execute("pragma integrity_check").fetchone() != ("ok",):
                raise ValueError("snapshot mismatch")
            return dict(simulated_rpo_s=outage-rows[-1][0],
                        local_rto_s=time.perf_counter()-start)


def sales_gate(reports, approved_runs=()):
    def eligible(profile, r):
        devices, eps = PROFILES[profile]
        cost = r.get("cost_per_hour_usd")
        seconds = r.get("seconds")
        return (type(seconds) is int and seconds > 0
                and r.get("run_id") in approved_runs and bool(r.get("run_id"))
                and r.get("devices") == r.get("observed_devices") == devices
                and r.get("target_eps") == eps
                and r.get("sent") == r.get("unique") == eps * seconds
                and all(type(r.get(k)) is int and r[k] == 0 for k in
                        ("lost", "duplicates", "invalid", "completed_after_window"))
                and type(cost) in (float, int) and math.isfinite(cost) and cost > 0
                and bool(r.get("cost_receipt")))
    return {p: eligible(p, reports.get(p, {})) for p in PROFILES}

def recovery_metrics(source, target, last_recovered, outage, verified):
    """Compute observed seconds from operator-supplied UTC-aware drill timestamps."""
    from datetime import timezone

    if not source.strip() or not target.strip() or source.strip().casefold() == target.strip().casefold():
        raise ValueError("distinct machine identifiers required")
    times = (last_recovered, outage, verified)
    if any(t.utcoffset() is None for t in times):
        raise ValueError("timezone required")
    point, down, ready = (t.astimezone(timezone.utc) for t in times)
    if not point <= down <= ready:
        raise ValueError("invalid recovery timeline")
    return dict(rpo_s=(down-point).total_seconds(), rto_s=(ready-down).total_seconds())
