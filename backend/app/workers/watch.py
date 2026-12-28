"""Run periodically outside Celery with python -m app.workers.watch DIRECTORY ON_CALL."""
import json
import logging
import math
import os
import re
import sys
import time
from pathlib import Path
from uuid import uuid4

MAX_PULSE_BYTES = 64
MAX_STATE_BYTES = 1024
logger = logging.getLogger(__name__)


def save(path, data):
    tmp = path.with_name(uuid4().hex)
    tmp.write_text(json.dumps(data), encoding="utf8")
    tmp.replace(path)


def pulse(role, **kwargs):
    if directory := os.getenv("SENTINEL_WATCH_DIR"):
        save(Path(directory) / role, time.time())


def _fresh_pulse(path, now, timeout):
    # pulse() writes one JSON number. float(text) also accepts malformed
    # records such as "+123" and "1_23", which could clear a down alert.
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_PULSE_BYTES + 1)
        if len(raw) > MAX_PULSE_BYTES:
            return False
        stamp = json.loads(raw.decode("ascii"))
    except (OSError, ValueError):
        return False
    return (
        type(stamp) in (int, float)
        and math.isfinite(stamp)
        and 0 <= now - stamp <= timeout
    )


def _read_state(path, role):
    # Only a complete record can establish a prior outage or defer a retry.
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_STATE_BYTES + 1)
        if len(raw) <= MAX_STATE_BYTES:
            state = json.loads(raw.decode("utf8"))
            if (
                isinstance(state, dict)
                and state.get("event") in ("up", "down")
                and isinstance(state.get("id"), str)
                and re.fullmatch("[0-9a-f]{32}", state["id"])
                and type(state.get("failures")) is int
                and state["failures"] >= 0
                and type(state.get("due")) in (int, float)
                and math.isfinite(state["due"])
                and state["due"] >= 0
            ):
                return state
    except FileNotFoundError:
        return {}
    except (ValueError, OverflowError, RecursionError):
        pass
    logger.warning("Invalid %s notification state; using current pulse only", role)
    return {}


def check(root, recipient, now, deliver, timeout=90, repeat=900):
    """Single external checker. Retry failed deliveries after 10, 20, ... up to 300s."""
    for role in ("worker", "scheduler"):
        healthy = _fresh_pulse(root / role, now, timeout)
        path = root / (role + ".json")
        state = _read_state(path, role)
        event = "up" if healthy else "down"
        if healthy and not state:
            continue
        if state.get("event") != event:
            state = dict(event=event, id=uuid4().hex, failures=0, due=now)
            save(path, state)
        if now < state["due"]:
            continue
        try:
            sent = deliver(dict(role=role, event=event, recipient=recipient, id=state["id"]))
        except OSError:
            sent = False
        if sent and healthy:
            path.unlink()
            continue
        if sent:
            state.update(due=now + repeat, failures=0, id=uuid4().hex)
        else:
            state["due"] = now + min(300, 10 * 2 ** min(state["failures"], 5))
            state["failures"] += 1
        save(path, state)


def enqueue(root, message):
    save(root / ("oncall-" + message["id"] + ".json"), message)
    return True


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    check(folder, sys.argv[2], time.time(), lambda message: enqueue(folder, message))
