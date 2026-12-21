# Stage 10 capacity and recovery proposal

Planning assumptions for a synthetic lab only. No performance result or production
commitment. Use one pinned commit and image digests for all measurements.

| Dimension | Proposed target | Evidence |
|---|---|---|
| Fleet | 100 synthetic devices | Count distinct device identifiers |
| Ingest | 20 events/s for 30 min, then 100/s for 5 min | Reconcile 66,000 unique IDs after drain |
| Correctness | Zero unexplained missing IDs and duplicate stored IDs | Compare ID sets, retry separately |
| Search | p95 under 2 s for one device over 24 hours | 100 timed requests, 5 warmups excluded, record errors |
| Retention | 7 days online | Confirm oldest and newest timestamps after expiry |
| Recovery | RPO 24 h, RTO 60 min | Daily backup, timed restoration into an empty target |
| Cost | No paid services or incremental spend | Report local CPU hours, peak memory and disk usage |

At 20 events/s the week contains 12,096,000 records. Assuming 1 KiB per event,
the payload alone is 11.54 GiB. Reserve a provisional 46.15 GiB for a fourfold
storage budget including indexes and working space. Measure actual table, index,
WAL and backup sizes separately before extrapolating. A 24-hour query needs a
preloaded full-day fixture. A 35-minute ingestion run cannot prove seven-day expiry.

Record the candidate, resource limits, fixture digest, achieved rates, latency
distribution, error counts, queue drain time and recovery timings in one report.
Keep failed runs. Mark missing data unknown. Stop on shared infrastructure, unexpected
outbound traffic or exhaustion of the lab quota. No load run on shared Docker.
