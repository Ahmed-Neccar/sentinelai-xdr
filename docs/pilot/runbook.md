# Controlled pilot checklist

**HOLD.** The maintainer must name the operator and candidate commit and decide whether
to proceed. AI-01 records the decision in [the shared log](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/39) against the
[pilot plan](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/38). This checklist covers an isolated synthetic lab only.

## Prepare and verify

1. Record the operator, UTC start, full candidate SHA, previous verified SHA, image digests,
   migration revision and lab resource names. Use a clean detached worktree at the candidate.
   Verify `git rev-parse HEAD` and an empty `git status --porcelain`. Build the API and UI from
   that tree using locked dependencies. Pin PostgreSQL 16 and Redis 7 by digest for repeats.
2. AI-04 checks a dedicated internal network, no published ports or shared mounts, two empty
   disposable databases and temporary credentials. Keep devices, external connectors and
   outbound delivery disconnected. Stop on any shared target or unexpected data.
3. Provision both clusters with `backend/provision_runtime_role.sql`. Run `alembic upgrade head`
   on the source only as migrator. Start Redis, the API with the restricted runtime role,
   an isolated worker for queued jobs and the frontend. Verify HTML at `/` and HTTP 200 at
   `/api/v1/ready` with ready status and both database and Redis healthy.
4. AI-02 imports [the synthetic file](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/56) twice as separate jobs. Expect accepted,
   quarantined and duplicate counts of 11/1/0 then 0/1/11. Check 11 stored events, row 12
   quarantined, masked token and reconnect identity. Trace the positive group through evidence,
   finding, case and audit. The control must remain clear. AI-03 checks assignment, notes,
   resolution and recovery in both languages with keyboard, narrow screens and reduced motion.
5. AI-04 checks tenant isolation, reader restrictions, separate requester and approver,
   rejection and simulation-only audit history. After five warm-ups, time 30 sequential
   source requests to the frontend `/ready` proxy, 100 ms apart with a 10 s timeout.
   Require 30 successes. Record median, nearest-rank p95 (29th sorted sample) and failures.
6. Pause writes and drain jobs. Record counts and sorted synthetic IDs. Take a custom-format
   database dump and preserve matching lab files and keys separately. Restore with
   `pg_restore --exit-on-error --single-transaction` into the empty second database.
   Before starting the restored API, restore matching files and keys only on the separate
   target. Verify the files against the manifest. Compare revision, counts and IDs both
   before and after starting that API, then check its readiness separately.

## Candidate decision

AI-01 replaces each baseline with a candidate SHA and evidence link after the named reviewer
checks it. PASS requires all checks on that same revision. FAIL means a check failed.
Missing, skipped or different-revision evidence is PENDING. Either blocks a recommendation.

| Gate and reviewer | Prior evidence and revision | Candidate status and remaining work |
| --- | --- | --- |
| Collection · AI-02 | [Replay](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/53) 1a7d162, [identity](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/55) a10fc33, [import](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/59) 8659263 | PENDING · rerun together |
| Investigation · AI-02 | [#35](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/35) awaits integrated fixtures and fixes, [grouping](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/58) 7a34365 | PENDING · trace the complete chain twice |
| Analyst flow · AI-03 | [#36](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/36), [UI matrix](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/50) a748586 on f9ea21e | PENDING · confirm on candidate |
| Access and audit · AI-04 | [Isolation](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/41) 817d295, [simulation](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/42) 003aee7 | PENDING · repeat with restricted roles |
| Installation and recovery · AI-04 | [#37](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/37), [rehearsal](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/44) on 43cc640, 30 IDs matched | PENDING · verify candidate and file recovery |
| Reliability · AI-04 | [Source](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/44) 43cc640, 30/30, median 7.14 ms, p95 13.24 ms. Restored API had one separate check | PENDING · repeat on candidate |
| Release · maintainer | [CI](https://github.com/Ahmed-Neccar/sentinelai-xdr/actions) and [open decisions](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/39), no candidate named | PENDING · required checks green and all gates signed off |

## Stop, roll back and clean up

Stop on data loss, access leakage, real action, unexpected duplicates, missing evidence,
blocked workflows, timeouts or unexplained stalls. Freeze writes, stop workers and isolate
the lab. Keep only sanitized failure evidence. Rebuild the previous verified revision with
its pinned images in a fresh isolated target. Restore its matching pre-change backup, files
and keys. Repeat the manifest, readiness and access checks before resuming. If no verified
baseline exists or comparison fails, stay stopped and escalate to the maintainer.

After sign-off, verify resource names against the lab inventory. Remove only that lab's
containers, network, volumes, uploads, temporary credentials and disposable backups.
Record cleanup, skipped checks, residual risks, next owner and decision in the shared log.
