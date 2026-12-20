# Controlled pilot · Installation and recovery rehearsal

**Issue #37 · AI-04 · Baseline evidence**
Tested revision `43cc640083309b020da51a3bb4c496875cb91612` on the master branch. The checks below passed for this revision. Pilot approval is a separate maintainer decision. Repeat the rehearsal if the nominated candidate differs.

## Scope and isolation

A clean Git worktree supplied the backend and frontend Dockerfile build contexts. Local image ID prefixes were `476103cbac5a` and `0e3459471496` respectively. The runtime used a dedicated Docker internal network with no published ports or host data mounts. Two PostgreSQL 16 Alpine instances used independent empty memory-backed data directories. The other components were Redis 7 Alpine, the API and the Nginx frontend. No production records, shared database, external endpoints or real sensors were used.

## Reproduction and evidence

1. Build both images from the revision above. Use a unique internal network and disposable instances. Confirm both public schemas contain zero tables. Abort on any shared resource. Provision roles on each instance with `backend/provision_runtime_role.sql` and temporary credentials.
2. On the source only, run `alembic upgrade head` as the migrator. Start the API with the restricted runtime role, development settings, Redis and the Celery job runner setting. Confirm `/api/v1/ready` returns HTTP 200 with ready status, database and Redis true.
3. Seed the single bootstrapped organization with 30 synthetic data sources. Use names synthetic-1 through synthetic-30, type test, active status, empty JSON config and deterministic UUIDs from the PostgreSQL expression `md5('pilot37-' || i)::uuid` for i from 1 to 30.
4. Capture counts, schema version and all sorted data source IDs. Stream a custom-format `pg_dump -Fc` in memory and run `pg_restore --exit-on-error --single-transaction` against the empty second instance as the isolated database owner. Do not migrate or seed the destination first.
5. Compare the manifest immediately after restore. Start another API against the restored instance using the runtime role. Verify direct readiness and repeat the comparison after startup. All three manifests matched.
6. Check that the frontend serves HTML at the root. Probe the source through the frontend readiness proxy as described below. Stop the disposable containers and remove the internal network. The rehearsal completed cleanup.

| Check | Source | Restored | After restored API startup |
| --- | ---: | ---: | ---: |
| Alembic revision | 021 | 021 | 021 |
| Organizations | 1 | 1 | 1 |
| Data sources | 30 | 30 | 30 |
| Roles | 4 | 4 | 4 |
| Detection rules | 38 | 38 | 38 |

All 30 sorted source IDs matched. The first three synthetic IDs were:

- `061d4e06-0917-946a-54c8-a3a7a5457874`
- `0b89d29a-3436-db05-5312-c75436f92846`
- `161ae70a-3987-bd97-8b1a-775fbd471faa`

## Readiness

An in-network Python client checked the frontend's `/ready` route to the source API. After startup and five successful warm-ups it sent 30 sequential requests with a 100 ms pause between requests and a 10 s timeout. Each measurement covered the HTTP request through JSON parsing using a monotonic performance clock. Success required HTTP 200, status ready and both dependency flags true.

**30 passed, 0 failures, 0 skipped.** Median 7.1395 ms (middle pair 7.121 and 7.158). Nearest-rank p95 13.236 ms (29th ordered observation). Maximum 14.395 ms.

Raw elapsed milliseconds in request order:

```text
4.700 5.098 6.908 9.098 6.270 9.070 12.615 10.662 6.004 7.761
13.236 11.537 14.395 8.001 7.158 5.015 6.868 8.502 7.121 7.878
8.873 5.996 5.241 5.364 5.430 9.246 10.408 6.504 5.976 5.315
```

This smoke run covers database recovery and application startup with a small synthetic workload. The restored API had a separate direct readiness check. The timing series applies only to the source stack. Worker processing, scheduled backups, persistent file recovery, TLS, sustained load and production capacity were outside this run.
