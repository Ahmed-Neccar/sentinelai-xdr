# Pilot import and expected outcomes

Use an empty, isolated test organization. No sensor, cloud account or live traffic is needed.
Save the array as UTF-8 `pilot26.json`. As an analyst or administrator, send one multipart
`POST /api/v1/ingest/upload` with `file` set to this file and `adapter=generic_json`.
Omit `Idempotency-Key` for both runs. Use the returned `id` to follow each job with
`GET /api/v1/ingest/jobs/{id}`. Wait for completion before reading its stats.
Use the UTC interval 2026-01-15 12:00:00 through 12:02:00 when inspecting these historical events.

| Rows (1-based) | Same generic JSON upload | Expected normalized evidence |
| --- | --- | --- |
| 1 | Endpoint | One `process.start` on `lab-pc`, with `attributes.process_name` equal to `notepad.exe`. |
| 2 | Network | One connection from the same host to TCP port 443. Check `dst_port` and `attributes.protocol`. |
| 3–10 | Identity | Eight failures for `attributes.username=lab-user` from one source in 70 seconds. |
| 11 | Negative control | One successful login from a different source with no preceding failures of its own. Expect `raw_payload.token` to equal `[redacted]`. |
| 12 | Invalid input | No event. Expect `quarantine_samples` to contain row 12 with `Invalid src_ip`. |

```json
[
  {"event_time":"2026-01-15T12:00:00Z","event_type":"process.start","host_id":"lab-pc","process_name":"notepad.exe","dedup_key":"pilot26-1"},
  {"event_time":"2026-01-15T12:00:10Z","event_type":"network.connection","host_id":"lab-pc","src_ip":"192.0.2.10","dst_ip":"198.51.100.20","dst_port":443,"protocol":"tcp","dedup_key":"pilot26-2"},
  {"event_time":"2026-01-15T12:00:20Z","event_type":"auth.failure","src_ip":"192.0.2.30","username":"lab-user","dedup_key":"pilot26-3"},
  {"event_time":"2026-01-15T12:00:30Z","event_type":"auth.failure","src_ip":"192.0.2.30","username":"lab-user","dedup_key":"pilot26-4"},
  {"event_time":"2026-01-15T12:00:40Z","event_type":"auth.failure","src_ip":"192.0.2.30","username":"lab-user","dedup_key":"pilot26-5"},
  {"event_time":"2026-01-15T12:00:50Z","event_type":"auth.failure","src_ip":"192.0.2.30","username":"lab-user","dedup_key":"pilot26-6"},
  {"event_time":"2026-01-15T12:01:00Z","event_type":"auth.failure","src_ip":"192.0.2.30","username":"lab-user","dedup_key":"pilot26-7"},
  {"event_time":"2026-01-15T12:01:10Z","event_type":"auth.failure","src_ip":"192.0.2.30","username":"lab-user","dedup_key":"pilot26-8"},
  {"event_time":"2026-01-15T12:01:20Z","event_type":"auth.failure","src_ip":"192.0.2.30","username":"lab-user","dedup_key":"pilot26-9"},
  {"event_time":"2026-01-15T12:01:30Z","event_type":"auth.failure","src_ip":"192.0.2.30","username":"lab-user","dedup_key":"pilot26-10"},
  {"event_time":"2026-01-15T12:01:40Z","event_type":"auth.success","src_ip":"192.0.2.40","username":"lab-control","token":"synthetic-marker","dedup_key":"pilot26-11"},
  {"event_time":"2026-01-15T12:01:50Z","event_type":"auth.failure","src_ip":"invalid","dedup_key":"pilot26-12"}
]
```

## Acceptance checks

| Completed job | accepted | quarantined | duplicates | Total stored events |
| --- | ---: | ---: | ---: | ---: |
| First upload | 11 | 1 | 0 | 11 |
| Same file, new job in the same organization | 0 | 1 | 11 | 11 |

Each row must contribute to exactly one counter per job. The [generic adapter](../../backend/app/ingestion/parsers.py)
rejects row 12 before insertion. The [worker](../../backend/app/ingestion/service.py) continues with valid rows.
The organization and `dedup_key` identify duplicates. Reusing an upload's original nonempty
`Idempotency-Key` returns the existing job instead of exercising row deduplication.

For the [built-in repeated authentication failures rule](../../backend/app/detection/builtin_rules.py),
expect one qualifying source group (`192.0.2.30`, threshold 8 in 300 seconds) and none for
`192.0.2.40`. Row 11 must stay out of that group's evidence. Verify rule execution and case
grouping separately in #31. A qualifying group alone does not establish a persisted finding or case.

Check field names against [NormalizedEventV1](../../backend/app/ingestion/schema.py).
Record the revision, observed counters and discrepancies for #30 and #35. Keep raw payloads out of public reports.
