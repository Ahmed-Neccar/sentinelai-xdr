# Event search baseline · #47

Tested API revision `43cc640` with Python 3.12, FastAPI TestClient and a disposable PostgreSQL 16 instance (migrations through 021, restricted runtime role). No live traffic or production records. Results are for sequential in-process API calls including database work and server serialization. They exclude browser rendering, proxy/network traffic, fixture setup and client-side JSON validation.

## Reproduce

From backend, use the same isolated, migrated test database setup as CI. Point DATABASE_URL and MFA_TEST_DATABASE_URL at the disposable runtime database. Never use a shared database.

```sh
SENTINEL_SEARCH_BENCH=1 python -m pytest -s -v tests/test_search_performance.py::test_event_search
SENTINEL_SEARCH_TIES=1 python -m pytest -v tests/test_search_performance.py::test_equal_timestamp_pages
```

Default CI runs the 1,000-event correctness case when the database fixture is available. The timing sweep and the known failing regression reproducer are opt-in. No latency threshold has been approved.

## Results

For each dataset seed one event per second, 20 host names and two event types. A second tenant holds 100 overlapping control events. Each query returns up to 20 items. Rotate through all seven scenarios for three warm-up rounds and 30 measured rounds. Each request checks status, total, page and exact ordered IDs. The p95 is the 29th ordered value of 30.

| Query | 1k median ms | 1k p95 ms | 10k median ms | 10k p95 ms |
| --- | ---: | ---: | ---: | ---: |
| First page | 11.675 | 13.661 | 15.028 | 18.079 |
| Last page | 11.585 | 14.328 | 15.283 | 16.960 |
| Host substring | 13.229 | 15.935 | 25.266 | 28.371 |
| Exact host | 12.147 | 14.257 | 13.198 | 14.573 |
| Event type substring | 13.755 | 19.081 | 23.916 | 27.713 |
| Type, severity, IP and time | 12.452 | 15.159 | 13.253 | 15.772 |
| No text matches | 12.931 | 15.640 | 25.834 | 30.858 |

All 420 timed requests passed for distinct timestamps. Additional checks cover unauthenticated access, tenant separation, the complete host search page sequence, an empty trailing page, inclusive time boundaries and equivalent UTC and UTC+03:00 ranges. Exact host lookup and host substring search returned the same IDs for the test label. Prefer the exact filter when the full host name is known. Repeat with representative concurrency and production-like data before setting service targets.

## Open correctness issue #48

A separate static fixture gives all 1,000 events the same timestamp. Two local runs returned 977 distinct IDs across 1,000 slots for both unfiltered and host substring queries. The type filter returned 327 distinct IDs across 334 slots. This indicates pagination omissions and duplicates, not deleted rows. Exact counts depend on the database plan.

A temporary test-only variant ordering by event time descending and then unique ID descending passed both the 1k correctness test and the tied-time regression. That API change is outside this PR. Keep #48 open until the implementation is reviewed and the reproducer passes on the integrated revision. Offset pagination during concurrent writes needs separate evaluation.
