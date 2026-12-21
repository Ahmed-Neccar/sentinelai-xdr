# AI-01 integration contracts for stages 5–9

All paths below use /api/v1 and the authenticated organization. No endpoint accepts
a tenant or actor from the request body. The existing case history remains GET
/cases/{case_id}/history. Verify permissions again whenever opening evidence.

## 5. Replay a saved device search

POST /event-search?page=1&size=20 with the following JSON.

    {"version":"v1","host":"pc-1","range":"24h","order":"desc"}

Save the returned criteria in the current user's organization-specific view storage.
Replay the criteria alone, resetting page to 1. Drop UI-only name and hidden columns,
omit empty filters and resolve source to its UUID. Existing browser views continue
using their original path until the UI adopts this API. No server-side view storage.
Host, type, severity and source are exact AND filters. Query matches literal text
in host or type without case sensitivity. Range supports 1h, 24h, 7d, all or fixed
with offset-aware start inclusive and end exclusive. Relative ranges move each call.
For multi-page reports freeze the bounds using as_of and a fixed start. Concurrent
backfills may still shift offsets. Sort by event time then UUID in the same direction.
Page starts at 1, size is 1–100. Event readers only. This does not replace PR #52.

## 6. Source lifecycle

Use existing cloud connector creation, replacement, enabled-state and revocation APIs.
GET /cloud-connectors/{connector_id}/health returns v1 state for administrators and
analysts. Revision is the row update timestamp, including polling changes. It is not
a credential history or concurrency token. Keep credentials out of evidence.
Latest job counters cover one source job. Null means unknown and zero means measured
zero. Quarantine is not confirmed loss. During an outage compare expected source IDs
against accepted and quarantined IDs in an isolated replay before declaring recovery.

## 7. Rule history

Read /rules/{rule_pk}/versions. Administrators POST the same body first to
/rules/{rule_pk}/preview and then to /rules/{rule_pk}/activate.

    {"expected_current":2,"target":1}

Preview compares stored fields and severity, without predicting finding counts.
Activation locks the tenant rule and audits a changed pointer. On 409 reload versions
and preview again. Reverse by exchanging the two versions. Prior findings keep their
original version. A newer built-in snapshot can advance the pointer on upgrade.

## 8. Model policy

ML_SCORING_ENABLED defaults to false. Enable only with trusted local iforest-v1
artifacts, features-v1 and the exact feature order in detection/ml/features.py.
Inputs are per-entity authentication counts, connections, distinct destination
ports and IPs and high-severity counts. Scores are not probabilities. Compare
rules alone against rules plus model on identical held-out entities and record
precision, recall, false positives and model digest. No measured benefit is claimed.
Set the switch to false and recreate scoring workers to disable it.

## 9. Evidence assistant

ASSISTANT_ENABLED defaults to false. Recreate the API after changing it.
POST /assistant/events accepts the search criteria above. It returns a deterministic
count and up to ten time-stamped event links. No prompts, external services, raw event
bodies or actions. A disabled assistant returns 404 for authorized callers.
