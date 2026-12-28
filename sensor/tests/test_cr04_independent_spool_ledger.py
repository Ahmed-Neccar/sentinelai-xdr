"""Independent CR04 file/ACK ledger; only explicit pytest temporary spool roots."""

import contextlib
import io
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import live_sensor as sensor  # noqa: E402

CLOCK = datetime(2026, 12, 28, 20, 0, tzinfo=UTC).timestamp()


def _rows(*keys):
    return [{"dedup_key": key, "fixture": "synthetic"} for key in keys]


def _seed(root, number, keys, stamp=CLOCK):
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"unsent-{number:04d}.json"
    path.write_text(json.dumps(_rows(*keys), indent=2), encoding="utf-8")
    os.utime(path, (stamp, stamp))
    return path


def _ids(path):
    return {row["dedup_key"] for row in json.loads(path.read_text(encoding="utf-8"))}


def _pending(root):
    batches = {p.name: _ids(p) for p in root.glob("unsent-*.json")}
    assert sum(len(keys) for keys in batches.values()) == len(set().union(*batches.values()))
    return set().union(*batches.values())


def _picture(root):
    return {p.name: p.read_bytes() for p in root.iterdir()}


def _partition(generated, pending, confirmed, lost):
    assert pending.isdisjoint(confirmed) and pending.isdisjoint(lost)
    assert confirmed.isdisjoint(lost)
    assert generated == pending | confirmed | lost


def _mock_replay(root, reply):
    # The real ACK parser is exercised through an in-memory transport, no login,
    # key generation, signature, hardware, socket or real URL access.
    api = sensor.ApiClient.__new__(sensor.ApiClient)
    api.base_url = "https://fixture.invalid"
    api.access_token = "offline-fixture"
    api.session = httpx.Client(transport=httpx.MockTransport(reply), trust_env=False)
    with api.session, patch.object(sensor, "httpx", httpx), patch.object(
        api, "_before_send"
    ), patch.object(api, "_sensor_proof", return_value={}):
        return sensor.replay_spool(api, "synthetic", root, batch_size=8)


def test_ai05_cr04_expiry_partial_eviction_and_ack_partition(tmp_path):
    root, other = tmp_path / "local-a", tmp_path / "local-b"
    cutoff = CLOCK - sensor.SPOOL_MAX_AGE_SECONDS
    expired = _seed(root, 0, ("expired-1", "expired-2"), cutoff)
    first = _seed(root, 1, ("drop-1", "drop-2", "drop-3"))
    blocked = _seed(root, 2, ("pending-one",))
    tail = _seed(root, 3, ("tail-1", "tail-2"))
    _seed(other, 0, ("foreign-1", "foreign-2"), cutoff)
    foreign_before = _picture(other)
    new = _rows("new-1", "new-2", "new-3", "new-4")
    generated = _pending(root) | {row["dedup_key"] for row in new}
    assert len(generated) == 12
    actual_deleted, capacity_attempts = [], []
    original_unlink = Path.unlink
    notice = io.StringIO()

    def guarded_unlink(path, *args, **kwargs):
        assert path.is_relative_to(root)  # no physical deletion outside this fixture
        if path in (first, blocked, tail):
            capacity_attempts.append(path)
        if path == blocked:
            raise PermissionError("synthetic second capacity unlink failure")
        result = original_unlink(path, *args, **kwargs)
        if path in (expired, first, tail):
            actual_deleted.append(path)
        return result

    caught = None
    with patch.object(sensor.time, "time", return_value=CLOCK), patch.object(
        sensor, "SPOOL_MAX_FILES", 2
    ), patch.object(Path, "unlink", guarded_unlink), contextlib.redirect_stderr(notice):
        try:
            sensor.spool_events(root, new)
        except PermissionError as exc:
            caught = exc
    assert caught is not None
    assert actual_deleted == [expired, first] and capacity_attempts == [first, blocked]
    lost = {"expired-1", "expired-2", "drop-1", "drop-2", "drop-3"}
    confirmed, persisted, attempts = set(), set(), []
    assert len(list(root.glob("unsent-*.json"))) == 3  # limit temporarily exceeded
    assert _ids(blocked) == {"pending-one"} and _ids(tail) == {"tail-1", "tail-2"}
    _partition(generated, _pending(root), confirmed, lost)
    assert _picture(other) == foreign_before

    def responder(request):
        keys = [row["dedup_key"] for row in json.loads(request.content)["events"]]
        attempts.append(keys)
        assert not lost.intersection(keys)
        duplicates = sum(key in persisted for key in keys)
        persisted.update(keys)
        if len(attempts) == 2:
            # Server has stored the tail, but an incomplete response proves no full ACK.
            return httpx.Response(200, json={"accepted": 1, "duplicates": 0, "quarantined": 0})
        confirmed.update(keys)
        return httpx.Response(200, json={
            "accepted": len(keys) - duplicates, "duplicates": duplicates, "quarantined": 0,
        })

    with patch.object(sensor.time, "time", return_value=CLOCK):
        assert _mock_replay(root, responder) == 1
        assert confirmed == {"pending-one"}
        assert persisted == {"pending-one", "tail-1", "tail-2"}
        assert _pending(root) == {"tail-1", "tail-2", "new-1", "new-2", "new-3", "new-4"}
        _partition(generated, _pending(root), confirmed, lost)
        assert _mock_replay(root, responder) == 6
    assert confirmed == persisted == generated - lost
    assert attempts == [
        ["pending-one"], ["tail-1", "tail-2"], ["tail-1", "tail-2"],
        ["new-1", "new-2", "new-3", "new-4"],
    ]
    _partition(generated, _pending(root), confirmed, lost)
    assert _picture(other) == foreign_before
    # Count actual successful batch unlinks, not lost event IDs or failed attempts.
    output = notice.getvalue()
    assert output.count("Expired offline batch removed.") == 1
    assert output.count("dropped the 1 oldest batch(es)") == 1
    assert "dropped the 2" not in output
    assert "capacity could not be verified or enforced" in output


def test_ai05_cr04_stat_unknown_preserves_bytes_and_reports_pending(tmp_path):
    root, other = tmp_path / "size-a", tmp_path / "size-b"
    one = _seed(root, 1, ("one-1", "one-2", "one-3"))
    two = _seed(root, 2, ("two-1",))
    _seed(other, 1, ("isolated",))
    baseline, foreign = _picture(root), _picture(other)
    incoming = _rows("incoming-1", "incoming-2")
    incoming_size = len(json.dumps(incoming, indent=2).encode("utf-8"))
    budget = sum(len(blob) for blob in baseline.values()) + incoming_size - 1
    original_stat = Path.stat
    probes, notice = [], io.StringIO()

    def flaky_stat(path, *args, **kwargs):
        if path == two:
            probes.append(path)
            if len(probes) == 2:
                raise OSError("synthetic size read failed after scan")
        return original_stat(path, *args, **kwargs)

    failure = None
    with patch.object(sensor.time, "time", return_value=CLOCK), patch.object(
        sensor, "SPOOL_MAX_BYTES", budget
    ), patch.object(Path, "stat", flaky_stat), contextlib.redirect_stderr(notice):
        try:
            sensor.spool_events(root, incoming)
        except OSError as exc:
            failure = exc
    assert probes == [two, two]
    assert one.read_bytes() == baseline[one.name] and two.read_bytes() == baseline[two.name]
    assert len(list(root.glob("unsent-*.json"))) == 3
    assert sum(p.stat().st_size for p in root.glob("unsent-*.json")) == budget + 1
    generated = {"one-1", "one-2", "one-3", "two-1", "incoming-1", "incoming-2"}
    _partition(generated, _pending(root), set(), set())
    assert _picture(other) == foreign
    assert failure is not None, "unknown stat must not report a successful capacity result"
    assert "capacity could not be verified or enforced" in notice.getvalue()
    assert "dropped the" not in notice.getvalue()


def test_ai05_cr04_exact_byte_file_age_boundaries(tmp_path):
    root, other = tmp_path / "limits-a", tmp_path / "limits-b"
    cutoff = CLOCK - sensor.SPOOL_MAX_AGE_SECONDS
    expired = _seed(root, 0, ("exp-before",), cutoff - 1)
    edge = _seed(root, 1, ("exp-equal",), cutoff)
    fresh = _seed(root, 2, ("old-keep",), cutoff + 1)
    _seed(other, 1, ("other",), cutoff)
    foreign = _picture(other)
    middle = _rows("middle")
    limit = fresh.stat().st_size + len(json.dumps(middle, indent=2).encode("utf-8"))
    notice = io.StringIO()
    with patch.object(sensor.time, "time", return_value=CLOCK), patch.object(
        sensor, "SPOOL_MAX_FILES", 2
    ), patch.object(sensor, "SPOOL_MAX_BYTES", limit), contextlib.redirect_stderr(notice):
        saved = sensor.spool_events(root, middle)
        assert not expired.exists() and not edge.exists()
        assert fresh.exists() and saved.exists()
        assert sum(p.stat().st_size for p in root.glob("unsent-*.json")) == limit
        assert len(list(root.glob("unsent-*.json"))) == 2
        snapshot = _picture(root)
        try:
            sensor.spool_events(root, _rows("x" * (limit + 1)))
        except ValueError:
            pass
        else:
            raise AssertionError("oversized batch must be rejected before mutation")
        assert _picture(root) == snapshot
        latest = sensor.spool_events(root, _rows("latest"))
    assert latest.exists() and not fresh.exists()
    assert _pending(root) == {"middle", "latest"}
    assert sum(p.stat().st_size for p in root.glob("unsent-*.json")) <= limit
    assert _picture(other) == foreign
    output = notice.getvalue()
    assert output.count("Expired offline batch removed.") == 2
    assert output.count("dropped the 1 oldest batch(es)") == 1
    _partition({"exp-before", "exp-equal", "old-keep", "middle", "latest"},
               _pending(root), set(), {"exp-before", "exp-equal", "old-keep"})
