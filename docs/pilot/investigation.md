# Synthetic investigation rehearsal

Tested revision `4e4b18348db7d8d4c7af41050fb8c661fa6148ca` with a fresh PostgreSQL 16 database migrated to 021, the restricted runtime role and the inline job runner. The isolated container was removed after the check.

## Reproduction

Use the backend test tenant fixture, a temporary upload directory and the built-in rules installed by `seed_rules`. Follow the [fixture instructions](fixtures.md) with the in-process test client and the analyst role. Submit the same 12 rows twice to the same empty-at-start organization. Confirm distinct job IDs and read each completed job before the next upload. Inspect the tenant tables after each pass.

| Check | First expected | First observed | Repeat expected | Repeat observed |
| --- | ---: | ---: | ---: | ---: |
| Accepted | 11 | 11 | 0 | 0 |
| Quarantined | 1 | 1 | 1 | 1 |
| Duplicates | 0 | 0 | 11 | 11 |
| Stored events | 11 | 11 | 11 | 11 |
| New findings | 1 | 1 | 0 | 0 |
| Total cases | 1 | 1 | 1 | 1 |
| Total upload audit entries | 1 | 1 | 2 | 2 |

Both passes left one `auth_bruteforce` finding. Joining `DetectionEvidence` to `SecurityEvent` by event ID returned exactly eight references, matching the fixture keys for rows 3–10. Row 11 had a redacted token, was absent from evidence and produced no separate finding. The only `CaseDetection` link referenced this finding. Replay added no case or finding.

The isolated tenant recorded one additional `ingest.upload` audit entry per submission. Neither entry populated `target_id`. Counts and ordering support the observation in this sequential run. A direct audit-to-job ID match remains unverified. This rehearsal records evidence for maintainer review and does not authorize a pilot.
