# AI-01 · #185/#186/#187 — candidate evidence ledger

Scope: the 21 remaining items named in #185 comment 8100130573, plus
C2-07/19/21 and C4-02/16 (26 total). Base: master `eb31bb5`, previous AI-01
branch `8c0f470` (#246). Continue from that branch, do not duplicate its eleven
commits. Review the changes in stacked PR #247; it must not be merged before
the base is reviewed. Earlier pilot `af91052` remains HOLD.

Evidence below is from disposable synthetic data, isolated loopback PG 16.2
with the restricted application role at schema 025, Python 3.12 hashed
baseline, Node frontend and no live/paid provider. A "local" result is not
a task closure, release authorization, or operational/customer sign-off.
See the PR and #39 for the final exact remote tree/commit and test counts.

| Task | Candidate evidence / change | Outstanding acceptance or boundary |
| --- | --- | --- |
| C1-01 | Previous complete-manifest guard retained; cross-platform distribution regression; missing/wrong manifest rejected. | Review and merge by maintainer; actual immutable build artifact provenance. |
| C1-03 | Actual HTTP tenant API key issue/rotate/revoke, old/foreign-key denial, commit-linked audit chain. | Independent acceptance on combined candidate. |
| C1-07 | Retained #246 provider restrictions and shared quota; pass environment into API/worker Compose. Mocked unavailable/local/hosted provider and quota tests. | Actual local model and durable shared Redis/provider quota evidence; no spending. |
| C1-08 | Retained advisor negative tests for authorization and unsupported/no-evidence response. | Independent acceptance on combined candidate. |
| C1-09 | Bilingual HTTP evidence and upload trace tests from #246, device and risk evidence preserved. | Independent frontend/HTTP combined candidate. |
| C1-10 | Allowlist and cost override/rejection tests for advisor plans. | Real provider budget and latency validation pending. |
| C1-11 | Advisor decision/audit trace, stale evidence and simulated-only response tests. | Human approval in actual customer workflow. |
| C1-12 | Tenant archive days setting + administrator-only restore with original ID and ingested time; two-tenant HTTP regression. | Real retention/storage operating capacity. |
| C1-13 | Retained FIFO spool clock fix; same retained failed job replay, bounded queue, missing/unsafe file rejection, audit; signed central cross-session replay test. | Actual broker fault/retry, real OS sensor capture; do not infer a complete field replay. |
| C1-14 | Existing 100k SQLite keyset query plan/queue-bound test, actual PostgreSQL 1k/10k HTTP search rehearsal and two keyset windows. | Target production data volumes, sustained concurrent load, field latency/SLO. |
| C1-15 | `scripts/ai01_pg_failover.py`: physical loopback standby, both old event IDs preserved and a new post-promotion write. | Separate hosts, quorum/fencing, Patroni/HAProxy, worker failover and RPO/RTO under traffic. |
| C1-16 | Health/alert, timeout and operational synthetic checks from existing test suites. | Real on-call receipt, escalation, handoff and acknowledgement. |
| C1-17 | Existing authenticated encrypted backup and secondary-key recovery flow plus restore to a distinct empty PostgreSQL database, verified probe identity. | Separate host, authorized key custody and measured field recovery objectives. |
| C1-18 | 500 remains eligible for both Professional and Enterprise; opt-in recommendation deterministically selects Professional unless Enterprise features are needed. | Product owner acceptance of recommended tier and price schedule; default eligibility unchanged. |
| C1-19 | Opt-in Ed25519 signed tenant snapshots applied via real admin-only API: trial, paid, grace, expired, revoke, tamper/foreign/revision/clock rollback denial and audit. | Trusted offline issuer and independent anti-rollback state/key rotation policy, payment integration. |
| C1-20 | Active registered devices counted in PG; capacity checked before enrollment/ingest; past expiry reads retained while new ingestion denied. Cloud polling blocked when inactive. | Sizing real fleet and full commercial feature gates; no production billing or subscription enforcement claim. |
| C1-21 | Existing HMAC invoice sandbox: repeat notifications idempotent, rejects conflicting/invalid inputs. | Select provider and authorized test account, validate real webhook signature/replay, no live payments. |
| C1-22 | Management API lab verifies bearer auth, customer–organization ownership, support separation, invalid reassignment and delete conflict. | Integrate/verify deployed tenant service and staff/customer identities; separate lab SQLite is not production API. |
| C1-23 | Existing bootstrap, TLS expiry/hostname and invalid configuration regression; disposable OpenSSL cert works on Linux without PowerShell. | Clean supported machine, actual container stack, TLS/end-to-end install and uninstall. |
| C1-24 | Manifest stage rejection/rollback and actual PostgreSQL 021 → 025 → 021 → 025 with restricted-role readiness and preserved earlier event ID. | Real signed artifact upgrade, rollback of a populated 025 dataset (024 downgrade removes new archives), verified backup + deployment operator. |
| C1-25 | Aggregate customer estimate CLI with synthetic capacity/hardware/license budgets and redundant worker estimate. | Authorized customer aggregate, cost evidence and commercial approval; no invented customer values. |
| C2-07 | Signed heartbeat delivers only assigned policy; offline/online reconnect, foreign/analyst denial and policy audit. | Field signed sensor rollout with independent QA. |
| C2-19 | AWS, Azure Activity, Entra and GCP bounded page continuations persist a fixed original query in PostgreSQL; failed fetch leaves checkpoint; replay deduplicates, and inactive licensing prevents provider calls. | Real provider failure/rate-limit/expired-cursor semantics, credentials and field capacity. |
| C2-21 | AWS CloudTrail, Azure Activity, Entra and GCP read-only mocked calls through actual worker ingestion and checkpoint/replay; GCP signed OAuth and curated payload. | Customer-owned AWS/Azure/GCP credential/scope and provider test accounts; no actual cloud calls. |
| C4-02 | Previous source at schema 021, actual upgrade/downgrade/re-upgrade and old synthetic probe persistence/readiness; distinct recovered DB. | Combined final candidate and packaged migration on separate staging host. |
| C4-16 | Source inventory/notice guard retained; all 17 dependency proposals screened independently with positive, failing and blocked evidence in [DEPENDENCY_REVIEW.md](DEPENDENCY_REVIEW.md). | Do not merge dependency changes; CI runners, broker, real image SBOM, platform, optional locks and peer conflicts remain open. |

## API contract for integration owners

Existing upload/live/connector APIs retain their previous response schemas.
Additive operations:

- Administrator `GET /api/v1/commercial/license` returns
  `enforced, phase, plan, devices, seats, read, write, revision, expires_at`.
  `POST` on the same path accepts `{"body": "...", "signature": "..."}`.
  Body is the exact UTF-8 JSON signed by a trusted offline Ed25519 issuer;
  signature is standard base64. A paid/trial snapshot contains
  `site` (organization UUID), `revision` (increasing positive integer),
  `kind`, `plan` (Starter/Professional/Enterprise), `seats`, `start`,
  `end`, `grace` (Unix seconds / grace duration). Trial at most 14 days,
  no trial grace. A revocation has only site/revision/kind=revoke.
  `SENTINEL_LICENSE_PUBLIC_KEY` is base64 raw 32-byte public key, configured
  identically on API and worker; never publish issuer private keys. Disabled
  by default for legacy deployments. No network issuer or payment flow.
  A local database backup restored from before a revocation can defeat
  locally persisted revision/clock history; operator/issuer reconciliation
  and external monotonic state are required before commercial sign-off.
- Tenant-admin failed upload replay preserves the original job and uses
  retained file contents; no arbitrary paths. Refer to the OpenAPI contract.
- GCP connector provider is `gcp_audit`; existing provider/config/credentials/
  enabled fields retained. Credentials for the GCP read-only service account
  stay encrypted; cleartext private keys must never go into logs or the repo.
- Existing package eligibility output unchanged; new recommendation is opt-in.

## Reproduction boundaries

Run the existing isolated PG script with a separate previous-source checkout
and a synthetic-only generation target; see `scripts/commercial_pg.py --help`.
Run `scripts/ai01_pg_failover.py --help` for the disposable PostgreSQL binary
paths. No connection to a deployed customer database is permitted. Full
sensor tests that import Scapy packet capture cannot collect in a sandbox
without raw/netlink socket permissions; run them independently on an authorized
sensor lab rather than weakening this restriction.

## Recorded lab observations

- Integrated backend tree at local commit `99a6ef0` (identical remote tree
  `4b22546f5a90c08fa2f28edd7c32e84d8deb3710`): 587 passed, 2 skipped,
  67 subtests passed, four warnings, 217 seconds with the optional 1k/10k
  HTTP benchmark enabled. The final targeted rerun validated the subsequent
  licensing, fleet, replay and GCP changes. The later PostgreSQL plan gate
  initially failed: correct 100-row windows were returned, but the natural
  optimizer chose the single-column time index with incremental sorting,
  even after fresh statistics on the 10k + 1k tenant dataset. Do not claim
  composite-index use from the SQLite plan alone.
- Repeat 10k HTTP benchmark, 30 measured requests per scenario after three
  warm-ups (ms, local in-process HTTP and real PG, not field SLO):

  | Scenario | Median | p95 |
  | --- | ---: | ---: |
  | First page | 21.244 | 30.566 |
  | Last page | 20.977 | 33.272 |
  | Text host | 34.060 | 57.968 |
  | Exact host | 20.429 | 25.357 |
  | Text event type | 32.846 | 70.614 |
  | Combined filters | 20.028 | 29.184 |
  | No match | 35.122 | 49.764 |

- Node script suites: 26/26; frontend 60 test files, 345/345 tests and build
  (non-blocking large-chunk warning); standalone operations/PG/recovery
  checks 9 tests and 3 subtests passed. Ruff and mypy (114 source files) passed.
- Synthetic sensor full attempt: 86 passed and 133 subtests passed;
  one ARP test failed and six test modules could not collect with
  `PermissionError` on raw/netlink sockets. Focused fleet/queue suite 19/19.
  The lab did not circumvent the OS restriction.
- Migration rehearsal: old 021 event ID and restricted-role readiness
  retained after 025 → 021 → 025. Encrypted restore to a separate database
  using only secondary recovery key: 0.769 s. Single-host manual replication
  promotion: 0.122 s, 2/2 existing IDs and one new write. Both timing
  observations are local demonstration values, not customer RTO/RPO.
- High-neighbor plan rehearsal: 10,000 visible rows plus 100,000 rows in
  another tenant with fresh stats; both 100-row keyset windows returned
  exact expected IDs under the configured two-second statement budget.
  First window chose `event_seek` (EXPLAIN ANALYZE 0.067 ms); continuation
  chose `ix_security_events_event_time` with incremental sort (0.173 ms).
  No forced planner switches. Strict "both windows use event_seek" remains
  unproven; opt in with `SENTINEL_SEARCH_REQUIRE_SEEK=1`. For the normal
  benchmark set `SENTINEL_SEARCH_BENCH=1`. Optional
  `SENTINEL_SEARCH_PLAN_ADMIN_DSN` refreshes statistics only on the same
  explicit disposable loopback DB, never by elevating the runtime role.


## Last integration and cloud continuation follow-up

The second full backend run at local `ebe3cc8` (remote `356b2b1`, tree
`64e69bf26b2b3df657be03f230f31cde23f7fd08`) passed 587 tests and 67 subtests,
3 opt-in/conditional skips, 4 warnings in 164 seconds. After this commit,
review found descending AWS results could re-read the most recent pages
indefinitely when the old timestamp checkpoint hit the page cap. Azure
and Entra next-links likewise were not persisted. All now keep fixed
original start/end and the opaque provider-specific token or validated
HTTPS next-link; advance time only after the entire window completes.
Provider URLs outside the expected host, malformed/repeated continuation,
and failed polls do not advance the durable checkpoint. On the final
follow-up code, the focused cloud/parser/audit-export/license run passed
47 tests and 13 subtests against isolated PostgreSQL (2 warnings).
All four provider paths used mock transports, tenant DB and ingested
event identity reconciliation; no network provider/account access.
The first Entra test had a missing required status.errorCode and was
quarantined; the complete synthetic event succeeded on rerun.
The final cloud delta has focused coverage; the two full backend runs
preceded that last delta. Independent combined CI remains required.
