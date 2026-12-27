"""Offline checks on exported C4-09 samples. No traffic, approval or sales decision."""

import json
import math
import re
import sys
from collections import Counter
from pathlib import Path


def reconcile(sha, report):
    if not re.fullmatch("[0-9a-f]{40}", sha) or sha == "0" * 40 or report["sha"] != sha:
        raise ValueError("candidate mismatch")
    if report["simulation"] is not False or report["path"] != "ingest-api/search-api":
        raise ValueError("requires an end-to-end measurement")
    for key in ("lab_authorization", "run_id", "operator_ref", "fixture_digest"):
        if not isinstance(report[key], str) or not report[key].strip():
            raise ValueError(key)
    if not re.fullmatch("[0-9a-f]{64}", report["fixture_digest"]):
        raise ValueError("fixture digest")
    for key in ("errors", "backlog", "quarantined"):
        if type(report[key]) is not int or report[key] != 0:
            raise ValueError(key)

    # First attempts only. Retries are accounted for separately by the operator.
    sent = {}
    seconds = Counter()
    for row in report["sent"]:
        event, device, tick = row
        if type(tick) is not int or not 0 <= tick < 2100:
            raise ValueError("invalid second")
        if any(not isinstance(v, str) or not v.strip() for v in (event, device)):
            raise ValueError("empty identity")
        if event in sent:
            raise ValueError("duplicate input")
        sent[event] = device
        seconds[tick] += 1
    devices = set(sent.values())
    if len(devices) != 100 or any(
        seconds[t] != (20 if t < 1800 else 100) for t in range(2100)
    ):
        raise ValueError("device count or per-second profile")
    for event, device in report["stored"]:
        if event not in sent or sent.pop(event) != device:
            raise ValueError("unexpected, duplicate or misattributed stored event")
    if sent:
        raise ValueError("missing stored events")

    # Five warmups, then one successful 24-hour query per device.
    timings = []
    queried = set()
    if len(report["search"]) != 105:
        raise ValueError("expected 105 searches")
    for index, (device, hours, status, ms) in enumerate(report["search"]):
        if device not in devices or hours != 24 or status != 200:
            raise ValueError("search scope or status")
        if type(ms) not in (int, float) or not math.isfinite(ms) or ms <= 0:
            raise ValueError("latency")
        if index >= 5:
            timings.append(ms)
            queried.add(device)
    if devices != queried:
        raise ValueError("search coverage")
    p95 = sorted(timings)[94]
    if p95 >= 2000:
        raise ValueError("p95 threshold")
    return {"sha": sha, "matched": 66000, "p95_ms": p95, "review_required": True}


if __name__ == "__main__":
    try:
        print(json.dumps(reconcile(sys.argv[1], json.loads(Path(sys.argv[2]).read_text("utf8")))))
    except (OSError, ValueError, TypeError, KeyError, IndexError, OverflowError):
        sys.exit("Incomplete or inconsistent C4-09 evidence")
