# AI-01 · #185 · #247 follow-up

Base 38d16dc over #246. Implementation 7202bd3. Keep HOLD. AI-04 should integrate
the tip of this PR with current #248, #249 and applicable #250 checks. #251
f535eb2 was built with older UI and sensor commits. Its green CI is historical.

## AI-03 HTTP contract under /api/v1

- POST /saved-searches accepts name, criteria and optional strict boolean shared
  (default false). GET /saved-searches items carry shared and owned. For users
  with event read access, POST /saved-searches/{id}/run applies the caller's
  tenant. Only the owner can DELETE. Inaccessible IDs return 404.
- Administrators POST /recovery-jobs with operation backup or restore, a client
  UUID request_id and, only for restore, backup_id UUID. 202 returns id,
  operation, backup_id, requester, approver, requested_at, approved_at and status.
  GET /recovery-jobs/{id} reads the same representation. A different administrator
  POSTs /recovery-jobs/{id}/approve. Status changes from requested to approved.
  Identical creation retries return current state. Conflicts and self-approval
  return 409, wrong role 403, other tenant 404. Approval is an audit record.
  No worker runs here. Before any execution a separately authorized operator
  must verify the tenant's backup inventory, destination, keys and change window.
- Schema 026 preserves existing private searches. Downgrade refuses to discard
  approval history or shared flags. Test on an isolated database before rollout.

## Checks and remaining inputs

For the other per-item tests and external dependencies retain the
[26-item ledger](AI01_VALIDATION_2026-12-26.md) and #185 evidence at 38d16dc.
Do not promote those checks to the new revision.

| Items | Evidence and remaining work |
| --- | --- |
| C1-02 | Existing v1 contract, additive fields and routes. Pending full HTTP regression. |
| C1-04/06 | Existing case and simulation handler regressions passed locally. Human signoff pending. |
| C1-05 | SQLite handler checks for private, shared, caller replay and owner delete passed. PG HTTP pending. |
| C1-17 | Isolated SQL request/approval checks including two administrators passed with mock audit. PG role tests and separate host recovery pending. |
| C1-19/20 | Node offline lifecycle and seats passed. Configure SENTINEL_LICENSE_PREVIOUS_PUBLIC_KEY only during rotation to read stored signatures. New activations require the current key. PG rotation test pending. External issuer and rollback-resistant storage pending. |
| C1-21 | Local signed billing tests include message bounds and conflicting cancellation plan. Provider selection and test webhook credentials pending. |
| C1-22/23 | Windows loopback HTTPS shutdown precedes database cleanup. Real supported installation pending. |
| C1-01/24, C4-02 | Manifest schema 026, staged upgrade, rejected asynchronous probe and rollback tested locally. Fresh PG cycle and signed staging artifact pending. |
| C4-16 | Run node scripts/image-evidence.mjs build.json REPORT_DIR before signing. Supply one NAME.cdx.json per manifest image. Container metadata name must match manifest key with SHA-256 digest. Synthetic tests cover missing components, wrong identity and digest. Actual image scans, scanner provenance, signature and dependency approvals pending. |
