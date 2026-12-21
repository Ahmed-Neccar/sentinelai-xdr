"""Offline database-only workload, independent of PostgreSQL and the API."""
import sqlite3
from time import perf_counter, sleep
from uuid import uuid4


def run():
    db = sqlite3.connect(":memory:")
    db.executescript("""
        create table events(id text primary key, host text, tick int, seq int);
        create index timeline on events(host,tick,seq);
    """)
    expected = {f"c4-{i:03}": [] for i in range(100)}
    hosts = list(expected)
    late = []
    start = perf_counter()
    for tick in range(2100):
        sleep(max(0, start + tick - perf_counter()))
        rate = 20 if tick < 1800 else 100
        rows = []
        for seq in range(rate):
            host = hosts[(tick * rate + seq) % 100]
            key = uuid4().hex
            expected[host].append(key)
            rows.append((key, host, tick, seq))
        with db:
            db.executemany("insert into events values (?,?,?,?)", rows)
        if perf_counter() >= start + tick + 1: late.append(tick)
    sleep(max(0, start + 2100 - perf_counter()))
    assert db.execute("select count(*) from events").fetchone() == (66000,)
    timings = []
    for host, keys in expected.items():
        before = perf_counter()
        result = db.execute("select id from events where host=? order by tick desc, seq desc", (host,)).fetchall()
        timings.append(perf_counter() - before)
        assert len(keys) == 660 and [r[0] for r in result] == keys[::-1]
    p95 = sorted(timings)[94]
    print(f"SQLite late={len(late)} 100 hosts 66000 matched elapsed={perf_counter()-start:.2f}s p95={p95*1000:.4f}ms")
    assert not late, late[:5]
    assert p95 < 2


if __name__ == "__main__":
    run()
