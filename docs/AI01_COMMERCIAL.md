# AI-01 commercial verification guide

Track each item separately in [#185](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/185).
The [first pilot](pilot/af91052.md) ran against an earlier revision. Keep its
measurements separate from these tests. Record each new SHA and PR on GitHub.

## C1-01 and C1-24. Package a reviewed revision

Run in the root of a clean checkout with Node 22. Prepare build.json outside
the repository from the build system. Use exactly backend, frontend, postgres,
redis, nginx and prometheus as top-level keys. Each must contain the same full
Git SHA in sha and a resolved sha256 digest in digest. Do not substitute a
mutable tag or a checksum from another build.

~~~powershell
node scripts/candidate.mjs generate ../build.json | Set-Content -Encoding utf8NoBOM ../manifest.json
node scripts/candidate.mjs verify ../build.json ../manifest.json
node scripts/distribution.mjs pack ../release.gz ../build.json ../manifest.json
~~~

The pack command now requires both JSON files. It verifies compatibility,
schema 026, the image set and four dependency file hashes before creating the
archive. The packaged modules come from the verified Git commit. Save the
printed archive digest through an independent trusted channel. Verification
checks consistency only. It cannot establish registry provenance or sign off
a deployment. Run upgrade on a staging copy with the service stopped. Check
the staged database, TLS context and health before switching. Preserve the
previous directory for rollback. Never overwrite an active customer database.

## C1-07. Local inference and cloud limits

The advice service accepts AI_LOCAL_MODEL values llama3.2:1b (default) or
llama3.2:3b. Provision the chosen model on the local loopback service first.
An unknown model returns model_missing without contacting a provider.
Use deployment environment variables in the API process. No secrets belong
in this repository or in the manifest.

Cloud advice requires the administrator role, AI_ALLOW_CLOUD=1, AI_CLOUD_KEY,
a shared REDIS_URL and an explicit AI_CLOUD_CALLS_PER_24H between 1 and 999999.
Unset, zero and malformed quotas deny requests. The allowance is shared across
the deployment. Use an isolated durable Redis instance with eviction disabled.
The first reservation starts a fixed 24-hour window. A reservation counts even
when a provider times out. Redis failure blocks cloud advice. Resetting the
store loses the counter. A separate provider spending cap is still required
for monetary limits. The tests use mocked transport and no billed calls.

## Evidence map

Run backend pytest with an isolated migrated PostgreSQL database and the
restricted role, sensor pytest with synthetic inputs, and the Node checks from
the repository root after frontend npm ci. Collect results from the same SHA.

| C1 | Positive and negative evidence to examine | Remaining boundary |
|---|---|---|
| 02–03 | test_commercial_http.py, test_commercial_access.py and test_tenant_rls.py cover API version, validation, tenant denial and key rotation/revocation. | Retest each client contract on upgrade. |
| 04–06 | test_commercial_workflow*.py and test_response_lifecycle.py cover assignment, private queries, evidence links, expiry, approval, cancellation and rollback. | Simulation only. |
| 07–11 | test_ai_providers.py, test_ai_advisor.py, test_ai_reports.py and test_pilot_upload_trace.py cover stale decisions, bilingual references, foreign evidence denial, unsupported questions and disabled execution. | No paid AI or external model quality assessment. |
| 12–14 | test_advisor_local.py, test_scale_local.py, test_spool_replay.py and test_search_performance.py exercise retention, conflicts, bounded queues, retries and stable ordering. | One sensor writer process per spool. Node clock rollback does not alter original event times. |
| 15–17 | test_ha_stack.py, test_round_two.py, test_commercial_ops.py and recovery.test.mjs cover topology, simulated failover, health, encrypted backup and rejection of damaged input. | Require separate hosts, real failover and independent key custody before operational sign-off. |
| 18–21 | test_commercial_ops.py and commercial.test.mjs cover plan boundaries, offline entitlements, seat changes, expiry and duplicate sandbox notifications. | Local sandbox only. No charge or live entitlement. |
| 22–24 | distribution.test.mjs covers administrator setup, TLS checks, customer isolation, invalid packages, staged migration and rollback. | Verify the real artifact chain separately. |
| 25 | profile.test.mjs tests storage, throughput, redundant nodes and independent budget limits. | Authorized external customer evidence required. |

## C1-25. External validation preparation

Use scripts/profile.test.mjs for synthetic values. For a real assessment, keep
an approved aggregate JSON file in private storage. Include plan, devices,
averageEps, peakEps, storedBytesPerEvent, days, usableGBPerNode,
sustainedEpsPerNode, nodeCostCents, monthlySeatCents, hardwareBudgetCents,
annualLicenseBudgetCents, databaseHostCents and a three-letter currency.
Use positive integers and one currency with two decimal minor units. Exclude
customer names, contacts, tokens and raw telemetry.

~~~powershell
node scripts/customer-estimate.mjs ../private-profile.json
~~~

Compare the baseline and redundant worker estimates with dated hardware quotes,
measured sustained throughput and an approved price schedule. Record the
reviewer, date and residual gaps in the private evidence store. The CLI cannot
grant approval. Only a sanitized attestation belongs on GitHub.

## Current internal plan policy (V3)

| Display name | Signed wire name | Sensor cap | Retention default / cap | AI | Webhook |
| --- | --- | ---: | --- | --- | --- |
| Demo/Free | Starter | 2 | 7 / 7 days | Off | Off |
| Pro | Professional | 25 | 30 / 30 days | On | On |
| Enterprise | Enterprise | Unlimited | 90 days / no plan cap | On | On |

The wire names remain stable and are not aliases for newly signed payloads. Enterprise unlimited capacity is an explicitly supplied signed `seats: null`; a stated positive finite seat allocation (up to 2,147,483,647) remains its contractual cap, and missing or invalid allocations never mean unlimited. This is internal policy metadata, not a customer license, pricing commitment, live activation, production approval or a data-deletion instruction. Historical eligibility, capacity estimates and test records at earlier revisions remain dated evidence, not the current policy.

Effective worker retention for a configured active entitlement uses the lower of the
stored duration and the plan cap: 7 days for Demo/Free, 30 for Pro, and no
additional plan cap for Enterprise. Event hot and archive durations share that
total (hot duration takes priority); source-file upload retention is capped
separately. The worker rechecks the entitlement between committed batches and
skips cleanup if an effective entitlement is unavailable, invalid or over its
seat cap. The existing stored settings are not rewritten. The settings API
reports the effective hot/archive/upload durations and cleanup-enabled state
separately from stored values, with unavailable effective durations represented
as null. Explicit unconfigured local lab mode preserves existing local settings
and is not a commercial Demo/Free entitlement. The Enterprise 90-day figure is
the declared standard, not a mandatory configured duration. This scope does not
establish real deletion, restore, or production validation and does not change
snapshot, detection, case or audit-log retention.
