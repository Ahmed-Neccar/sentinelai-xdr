# Cloud identity and control-plane log import

This page describes offline file imports; file import does not contact the provider or require cloud API credentials. Separate lab read-only pollers exist (see [Cloud connectors](CLOUD_CONNECTORS.md)); an import is not live integration evidence. Use only exports from accounts you are authorized to monitor.

## Supported adapters

| Adapter | Expected export | Normalized signals | Privacy handling |
|---|---|---|---|
| `aws_cloudtrail` | CloudTrail JSON event array or `{ "Records": [...] }` | `cloud.aws.cloudtrail`, action, service, actor, account, region, outcome, source IP | Keeps a curated allowlist; omits request/response parameters and unrecognized identity fields |
| `azure_activity` | Azure Activity Log JSON array or `{ "value": [...] }` | `cloud.azure.activity`, operation, caller, subscription, tenant, status, source IP | Omits `claims` and arbitrary `properties`; keeps selected operation metadata |
| `entra_signin` | Microsoft Graph sign-in JSON array or `{ "value": [...] }` | `auth.success` / `auth.failure`, account, app, device ID, risk, source IP | Keeps selected status/device fields; omits token claims and unrecognized device fields |
| `gcp_audit` | Google Cloud audit entry JSON array or JSON Lines (API upload adapter) | `cloud.gcp.audit`, method, actor, service, resource, outcome, source IP | Curated normalized fields; arbitrary provider request/response bodies are not retained as event evidence |

All provider events use the same persisted event model and detection pipeline. Provider raw payloads are reduced to a provider-specific allowlist. Do not import exports containing secrets or data outside your retention policy. These files may still contain personal and account identifiers; protect the database and local `.env` accordingly.

## Synthetic walkthrough files

Use **Ingestion** and select the matching adapter for one of these clearly labeled examples:

- `data/samples/aws_cloudtrail_synthetic.json`
- `data/samples/azure_activity_synthetic.json`
- `data/samples/entra_signin_synthetic.json`

They use reserved example IP addresses and synthetic identities. They are fixtures, not real cloud activity. Expected review signals include a successful AWS IAM credential change, a successful Azure role assignment write, and a high-risk Entra sign-in.

## Live connector work remaining

Separate poller code supports provider credentials, encrypted storage, cursors, bounded pagination and retry contracts. A successful offline file import, including through the API, must not be described as verified live cloud integration. See the [support/evidence matrix](XDR_CAPABILITY_READINESS.md#sensor-and-connector-support-evidence-matrix) for current evidence and limitations.
