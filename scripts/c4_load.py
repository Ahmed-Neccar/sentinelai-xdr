"""Local single-worker simulation. Run python scripts/c4_load.py from repo root."""
import json
import math
import sys
import time
from pathlib import Path

import types
from unittest.mock import patch

# Load only the pure adapters, skipping the database service initializer.
package = types.ModuleType("app.ingestion")
package.__path__ = [str(Path("backend/app/ingestion").resolve())]
with patch.dict(sys.modules, {"app.ingestion": package}), patch.object(
    sys, "path", ["backend", *sys.path]
):
    from app.ingestion.parsers import normalize_generic, validate_normalized_event

PROFILES = {"C4-10": (500, 1000), "C4-11": (2500, 5000), "C4-12": (10000, 25000)}


def measure(devices, eps, seconds=3, validate=validate_normalized_event):
    batch = eps // 100
    total = eps * seconds
    assert batch * 100 == eps and batch > 0 and seconds > 0
    seen = set()
    hosts = set()
    delays = []
    stages = dict(generate=0., normalize=0., validate=0., account=0.)
    volume = duplicates = invalid = late = 0
    clock = time.perf_counter
    cpu = time.process_time()
    start = clock()
    for first in range(0, total, batch):
        due = start + first / eps
        time.sleep(max(0, due - clock()))
        t = clock()
        rows = [dict(event_time="2026-01-01T00:00:00Z", event_type="network",
                     host_id=f"lab-{i % devices}", src_ip="192.0.2.1", dedup_key=str(i))
                for i in range(first, first + batch)]
        volume += len(json.dumps(rows, separators=(",", ":")).encode())
        a = clock()
        normalized = [normalize_generic(row, i) for i, row in enumerate(rows, 1)]
        b = clock()
        accepted = [validate(row, i) for i, row in enumerate(normalized, 1)]
        c = clock()
        for row in accepted:
            if row is None:
                continue
            key = row["dedup_key"]
            if not key or not key.isdecimal() or int(key) >= total or row["host_id"] != f"lab-{int(key) % devices}":
                invalid += 1
            elif key in seen:
                duplicates += 1
            else:
                seen.add(key)
                hosts.add(row["host_id"])
                late += clock() > start + seconds
        end = clock()
        stages["generate"] += a - t
        stages["normalize"] += b - a
        stages["validate"] += c - b
        stages["account"] += end - c
        delays.extend([(end - due) * 1000] * batch)
    used = time.process_time() - cpu
    delays.sort()
    cores = used / seconds
    return dict(devices=devices, observed_devices=len(hosts), target_eps=eps,
                seconds=seconds, sent=total, unique=len(seen), lost=total-len(seen),
                duplicates=duplicates, invalid=invalid, completed_after_window=late,
                effective_eps=round(len(seen)/max(seconds, end-start), 1),
                p95_batch_completion_ms=round(delays[math.ceil(.95*total)-1], 2),
                stage_ms={k: round(v*1000, 2) for k, v in stages.items()},
                slowest_stage=max(stages, key=stages.get),
                cpu_seconds_per_million=round(used*1e6/total, 2),
                projected_cores_at_70pct=math.ceil(cores/.7),
                input_MB_s=round(volume/seconds/1e6, 3),
                raw_GB_day=round(volume/seconds*86400/1e9, 2))


if __name__ == "__main__":
    print(json.dumps({k: measure(*v) for k, v in PROFILES.items()}, indent=2))
