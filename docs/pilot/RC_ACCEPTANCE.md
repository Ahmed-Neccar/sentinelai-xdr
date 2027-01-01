# Isolated release-candidate acceptance

**HOLD for paid use and production.** Require written scope and an isolated,
credential-free synthetic lab with two tenants and one or two simulated sources.
No live collection, external targets, real accounts, model calls or notifications.
Stop for any external effect, real data, cross-tenant visibility or unreconciled record.

## Evidence per build

[TR operator drills, private evidence validation and release receipts](EVIDENCE_TR.md)
cover the additional checks in [Pilot evidence](../../.github/workflows/pilot-evidence.yml).
The paired runner jobs use a synthetic table, separate from the migrated 026 test.
They exercise three database restarts, reconcile a late row and six deletion markers,
and verify a disposable signature and four management modules. No private signing key,
private register or deployable installer is published.

PR #406 reported 19/19 in mixed lab scopes. The original owner ledger is private.
Do not substitute the Node test count or the 28 [commercial checks](../COMMERCIAL_EVIDENCE.md).
For each original ID require its requirement, full commit and tree SHA, fixture
digest, sanitized log identifier and digest, expected and observed values,
pass/fail/skip counts, named reviewer, date and remaining risks. Require all 19
unique IDs. Missing evidence stays pending. Verify the PR checkout tree and
the exact master push separately. Repeat mismatched checks on the same candidate.

## Seven default skips

Reference only: [#410 CI](https://github.com/Ahmed-Neccar/sentinelai-xdr/actions/runs/53171039385)
and [isolated checks](https://github.com/Ahmed-Neccar/sentinelai-xdr/actions/runs/53171039464)
at 035b5e9c47263c02f8e7d65ff5a9fbe8affea78b. Inspect pytest -ra on each build.
Require a passing result for every name in the applicable separate job.
Extra benchmark sizes cannot compensate for a missed test.

| Default backend skips | Required separate result | Owner |
| --- | --- | --- |
| test_redis_acceptance.py (2) | Both disposable Redis checks in CI backend | Backend |
| test_automation_history_pg.py (1) | Isolated pilot history, tenant simulation | Backend |
| test_c4_chain.py (1) | Replay-search, lost acknowledgement | Data QA |
| test_search_performance.py (2) | Replay-search, keyset plan and equal timestamps | DB QA |
| test_c4_timed.py (1) | Timed run, 66,000 IDs and 100 searches | Performance QA |

## Technical scope

- Record 30/30 warm readiness responses, median and p95. Readiness alone does
  not establish worker progress or sensor status. Reconcile two-tenant upload,
  quarantine, retry and CSV/JSON counts. Require zero unauthorized writes.
- Windows checks use temporary files and mocked operator decisions. The two
  POSIX cases belong to Linux. Require a separate authorized human review of
  browser and scheduled-task behavior with an inert supervisor. Follow the
  [credential migration guide](../RC2_SENSOR_CREDENTIALS.md).
- The 026 restore test covers two offline PostgreSQL clusters, tenant searches,
  the backup point, one subsequent edit, reconciliation and the 026/025/026 cycle.
  The full rehearsal still needs application files, configuration, independent
  key custody, post-backup writes and measured recovery on a second host.
  Proposed RPO 24 hours and RTO 60 minutes. Never overwrite the source.
- Record expiry and post-restore deletion separately for events, uploads,
  findings, cases, audit and backups. Keep AI, webhooks and live response off.
  An analyst must verify the recorded simulation outcome.

## Human decisions

From a clean checkout run
`node scripts/c4_notices.cjs ../new-private-review --require-complete`.
Use a fresh private directory outside the repository. Compare lock identities
and draft hashes with the actual delivery including OS packages and drivers.
Missing notices return nonzero. Never ship the draft. Neither review mode
grants distribution rights.

| Owner | Required signed evidence for this build | State |
| --- | --- | --- |
| Independent security reviewer | Scope, tenant controls, findings and retests with no open high-impact risk | HOLD |
| Legal and privacy owners | Ownership, redistribution, source offers, notices, processing and deletion | HOLD |
| Release manager and DBA | Verified package signature, independent trust anchor, clean install/removal, recovery timings | HOLD |
| Support and training leads | Named coverage, escalation, P1/P3 drills, TR/EN operator competency | HOLD |
| Customer and product owners | Written scope, 7–14 day pilot, UAT, feedback retest, exit and destruction record | HOLD |

Keep names, dates and signatures in the private register. A successful pilot
still requires a separate production decision.
