# SentinelAI XDR — Project Plan

## Purpose

SentinelAI XDR is a **locally deployable defensive security monitoring and detection platform**. It ingest authorized telemetry, normalizes events, runs transparent detections, correlates related alerts into cases, and presents an analyst dashboard.

This is **not** a commercial XDR, an IPS, or a guarantee of detecting zero-days. Machine-learning scores are **investigation signals**, not proof of malice.

## Scope of the initial release

In scope:

- Local Docker Compose lab bound to localhost
- JSON/CSV ingestion with job tracking
- Zeek JSON and Suricata EVE JSON adapters
- AWS CloudTrail (`aws_cloudtrail`) and Azure Activity Log (`azure_activity`) file adapters accept a single JSON event, an array of events, or an object containing an event array. The loader uses the first array it finds in this order: `events`, `Records`, `records`, `value`, `items`.
- Versioned rule-based detection with evidence
- Optional Isolation Forest anomaly scoring (separate from request handlers)
- Case management and conservative correlation
- RBAC (Administrator, Analyst, Auditor, Ingestion Service)
- Audit logging
- React dashboard backed by persisted data
- Synthetic demo dataset and reproducible evaluation artifacts

Out of scope (planned, labeled in UI):

- Automatic host isolation, firewall blocking, or shell-based remediation
- Live cloud log shipping (AWS/Azure/GCP)
- Multi-tenant SaaS isolation beyond a single-lab tenant
- Full Sigma language coverage
- Paid threat-intelligence feeds

## Endpoint identity in network events

Both synthetic records in `backend/tests/test_event_schema.py` report the same source IP. That match alone cannot verify that the events came from the same endpoint.

| Adapter | Supplied network metadata (selected fields) | Normalized fields | Verified endpoint identity |
| --- | --- | --- | --- |
| Zeek conn | `id.orig_h="192.0.2.10"`, `uid="C-unique-connection"` | `src_ip="192.0.2.10"`, `attributes.connection_id="C-unique-connection"`, `dedup_key="C-unique-connection"` | `host_id=None` |
| Suricata EVE alert | `src_ip="192.0.2.10"`, `host="sensor-east"` | `src_ip="192.0.2.10"`, `attributes.source_host_context="sensor-east"`, `dedup_key=None` | `host_id=None` |

## Nearby prior work (not forked)

A Flask prototype exists at `C:\Users\ahmed\MiniSIEM`. It uses in-memory counters and is not used as the codebase for this project. SentinelAI XDR is a new modular monolith with a real database and a documented threat model. `docs/TEST_PLAN.md` is a plan; it is not evidence that automated tests exist or pass.

## Environment snapshot (Phase 1 inspection)

| Tool | Observed |
|------|----------|
| Python | 3.12.10 via `py -3.12`; default `python` is 3.15.0 |
| Git | 2.54.0 |
| Docker | 29.3.1 |
| Docker Compose | v5.1.1 |
| Node.js / npm | Not on PATH at inspection time; frontend build targets Node 22 in Docker |
| PostgreSQL | Provided by Compose, not assumed host-installed |
| Existing repo | Empty git repo initialized at `~/Projects/sentinelai-xdr` |

**Compatibility assumption:** backend images and local venv use **Python 3.12**. Python 3.15 is not the supported runtime.

## Phases

| Phase | Goal | Exit criteria |
|-------|------|----------------|
| 1 | Docs, architecture, API, tests, decisions | Six core docs + STATUS.md |
| 2 | Monorepo, Compose, health, migrations, CI commands | Containers/health or documented local equivalent |
| 3 | Auth, RBAC, audit | Authz tests pass |
| 4 | Events + JSON/CSV ingestion | Sample import visible in API |
| 5 | Rule engine | Deterministic detection tests |
| 6 | Correlation + cases | Case lifecycle tests |
| 7 | Optional ML train/eval | Honest metrics, no leakage in splits |
| 8 | Zeek/Suricata adapters | Parser tests against sample logs |
| 9 | Dashboard, reports, empty/error states | Frontend build + critical tests |
| 10 | Validation, security checks, demo rehearsal | STATUS.md lists real results |

## Delivery principles

1. Small, verifiable steps; failing checks block the next feature.
2. No fabricated accuracy, screenshots, or integrations.
3. Secrets only via environment; `.env` is gitignored.
4. Simple modular monolith; Redis/Celery only for background jobs.
5. Response actions are **recommendations + lab simulation**, never privileged execution.

## Demo narrative (synthetic, labeled)

1. Bootstrap a development administrator.
2. Import `data/samples/auth_and_network_synthetic.json`.
3. Inspect the normalized events and look for repeated-authentication and distinct-port (port-scan-like) rule matches.
4. Open one of the resulting cases, add a note, and mark it as investigating. The demo findings are not guaranteed to appear in a single case. A new finding can join an open case only if it and an existing finding in that case share a source IP or a stable scoped entity, belong to compatible rule families (such as credential and discovery), and were created no more than 30 minutes apart. If no open case matches, the system creates a new case.
5. With the optional ML dependencies installed, run the offline synthetic evaluation from the repository root. Supply the required `--output` path.

   ```sh
   python scripts/ml/evaluate_ml.py --output ml-evaluation.json
   ```

   Open `ml-evaluation.json` in the repository root. The metrics reflect the synthetic generator's assumptions and cannot establish a real network's false-positive rate.
6. Export a report that states limitations.

## Success for a 2–4 week competition demo

A judge can clone/start the lab, log in, import labeled synthetic data, see detections with evidence, work a case, and read what the system does **not** claim.
