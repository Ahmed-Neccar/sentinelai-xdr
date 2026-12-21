"""Run periodically outside Celery with python -m app.workers.watch DIRECTORY ON_CALL."""
import json
import os
import sys
import time
from pathlib import Path
from uuid import uuid4


def save(path, data):
    tmp = path.with_name(uuid4().hex)
    tmp.write_text(json.dumps(data), encoding="utf8")
    tmp.replace(path)


def pulse(role, **kwargs):
    if directory := os.getenv("SENTINEL_WATCH_DIR"):
        save(Path(directory) / role, time.time())


def check(root, recipient, now, deliver, timeout=90, repeat=900):
    """Single external checker. Retry failed deliveries after 10, 20, ... up to 300s."""
    for role in ("worker", "scheduler"):
        try:
            age = now - float((root / role).read_text())
            healthy = 0 <= age <= timeout
        except (OSError, ValueError):
            healthy = False
        path = root / (role + ".json")
        state = json.loads(path.read_text()) if path.exists() else {}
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
