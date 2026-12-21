# Stage 11 release checklist

**Hold.** No release candidate has passed every gate. The local implementation
starts at 0f14bc2. Select a new immutable SHA after integration and record the
operator, prior verified SHA, dependency lock hashes and image digests.

## Compatibility scope

Target the repository image configuration, Python 3.12, PostgreSQL 16, Redis 7
and Node 22 for UI builds. Other combinations have no qualification here. No new
schema revision is required by these changes. Confirm the database is at the
candidate Alembic head. See [contracts](AI01_CONTRACTS.md) for behavior changes.
Existing model users must explicitly opt in after verifying their artifacts.

## Upgrade and rollback

1. In a dedicated isolated lab, take a backup and prove it restores into an empty
   database. Preserve the old deployment settings and image digests separately.
2. Pause ingestion, drain workers and record job counts. Build the candidate
   from a clean tree and locked dependencies. Review pending migrations and run
   them with the migrator role only. Start the restricted API and workers with
   both optional switches off. Check readiness and the UI.
3. Exercise the pilot [runbook](pilot/runbook.md), role denial tests, event replay,
   rule selection and reversal. Compare audit records, counts and tenant isolation.
   Record [capacity](AI01_CAPACITY.md) results on this exact SHA.
4. On regression stop new writes, preserve failed-run evidence and restore the
   previous API, worker and UI images and settings together. Where schemas differ,
   verify compatibility first or restore the verified backup to a separate target
   and reconcile intervening writes before routing traffic. Repeat readiness,
   authorization and replay checks. Never overwrite the only copy.

## Open gates

- Obtain independent review, passing CI and migrated PostgreSQL tests for this SHA.
- Resolve pilot plan #38 and recovery #37. Recheck #35 audit traceability and
  repeat source interruption and recovery against the same candidate.
- Verify browser integration and legacy pagination #48. New search routes do not
  change existing UI calls. Require model comparison evidence before opting in.
- Record actual capacity, independent assessment, outstanding high-impact findings
  and the written pilot decision before release. No live response, third-party
  assistant service, production rollout or paid capacity included.
