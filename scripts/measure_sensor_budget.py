"""Local upload budget probe. No capture, credentials, remote host or provider."""
import argparse
import json
import socket
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sensor"))
from live_sensor import ApiClient, ResourceWindow, peak_memory_bytes  # noqa: E402


def measure(seconds=0):
    api = ApiClient.__new__(ApiClient)
    body = json.dumps({"events": [{"id": i} for i in range(50)]}).encode()
    tx, rx = socket.socketpair()
    with tempfile.TemporaryDirectory() as folder, tx, rx, rx.makefile("rb") as stream:
        root = Path(folder)
        (root / "batch").write_bytes(body)
        api.usage = ResourceWindow()
        total = 0
        while total < 1000 or time.monotonic() - api.usage.started < seconds:
            api._before_send(len(body), 50, total % 10 == 9)
            tx.sendall(body)
            if stream.read(len(body)) != body:
                raise RuntimeError("payload mismatch")
            total += 1
        report = api.usage.report(root, peak_memory_bytes())
        report["elapsed_seconds"] = round(time.monotonic() - api.usage.started, 3)
        report["sent_bytes"] = len(body) * total
        return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, choices=(0, 60), default=0)
    result = measure(parser.parse_args().seconds)
    print(json.dumps(result))
    raise SystemExit(int(bool(result["exceeded"])))
