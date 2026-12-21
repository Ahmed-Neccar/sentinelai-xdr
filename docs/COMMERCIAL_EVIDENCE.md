# Commercial v1.0 evidence review

[AI-04 checklist #187](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/187) defines 28 independent checks. The maintainer selects a commit and a named operator. Generate a fresh matrix for each candidate. Keep private material in the approved evidence store. Put only sanitized summaries and links to public attestations in this matrix.

From the repository root in PowerShell, replace the sample revision selector with the approved checkout. Use a new output path for every candidate.

```powershell
$sha = git rev-parse HEAD
python backend/release_evidence.py $sha --init | Set-Content -Encoding utf8 "matrix-$sha.json"
python backend/release_evidence.py $sha --check "matrix-$sha.json"
```

The blank matrix must fail. Each C4 record needs the full candidate SHA, status, an implementation PR URL, an evidence URL, a test result including counts and skipped checks, residual risk and a named reviewer. Use repository links to a specific Actions run, issue or pull request comment, or a file pinned to the candidate. Keep evidence outside the tested tree so adding a report does not change its SHA.

Use PASS only after review. Use FAIL for a failed check and PENDING for missing evidence, a different build, skipped coverage or external sign-off still due. Exit 1 blocks incomplete matrices. Exit 2 indicates invalid input. Exit 0 indicates structural completeness only. The offline tool cannot authenticate the reviewer, inspect linked runs, verify signatures or grant approval. Compare each referenced run head with the approved SHA, confirm the results and preserve the signed decision separately.

## Collection plan

| Checks | Evidence to collect | Stop condition |
| --- | --- | --- |
| 01–02 | Matrix self-tests, empty database, migration history, previous build upgrade and rollback, row and ID comparison | Any revision mismatch or lost row |
| 03–05 | Correlate synthetic input IDs through detection, case, simulated decision, job and audit. Repeat after disconnect. Compare tenant, role, MFA and SSO controls separately. | Missing link, unauthorized result, unexplained duplicate or unresolved backlog |
| 06–08 | Record browser, viewport, locale, keyboard order and reduced motion. Track each platform and connector separately, including uninstall. Check redaction, citations and denied actions. | An untested combination or unsupported claim |
| 09–12 | Record per-profile throughput, unique IDs sent and stored, drain time, errors, search p95, CPU hours, peak memory, disk growth and actual cost. Follow [capacity proposal](AI01_CAPACITY.md). | An unmeasured tier stays unavailable for sale |
| 13–15 | Name operators, outage window, expected notification, failover target and independent restore host. Capture last recovered time, incident start and service-ready time. | Missing recovery evidence or unapproved infrastructure |
| 16–19 | Retain dependency inventory and SBOM, compatibility decisions, artifact digest, signature verification, escalation contacts and reviewed data flow. | Untraceable artifact or unresolved high-impact finding |
| 20–23 | Obtain independent assessment, remediation retest, privacy and licensing reviews, ISO gap register with named owners. | Missing authority, scope, date or reviewer |
| 24–28 | Attach support coverage and escalation roster, independent quality measurements, single-candidate rehearsal, customer authorization, feedback retests and signed decision. | Missing customer consent, operator, approval or closure evidence |

For recovery, compute RPO from the incident time minus the latest recovered committed event and RTO from service readiness minus incident start. Record UTC timestamps. A same-host restore cannot satisfy the independent host requirement.
