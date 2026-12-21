"""Local ticket reconciliation and simulated provider lifecycle evidence."""

import hashlib
import json

PROVIDERS = (
    "jira",
    "servicenow",
    "aws_cloudtrail",
    "azure_activity",
    "entra_signin",
    "email",
    "teams",
    "telegram",
    "slack",
    "misp",
    "virustotal",
    "abuseipdb",
    "docker_events",
    "kubernetes_audit",
    "zeek_json",
    "suricata_eve",
)


def ticket(db, provider, tenant, incident, title, severity, remote=None):
    """Reserve once before dispatch. Bind a later provider receipt by correlation."""
    if provider not in ("jira", "servicenow"):
        raise ValueError("unknown ticket system")
    if not all(isinstance(x, str) and x.strip() for x in (tenant, incident, title)):
        raise ValueError("missing ticket fields")
    levels = ("critical", "high", "medium", "low", "informational")
    rank = levels.index(severity) + 1
    key = hashlib.sha256(json.dumps([provider, tenant, incident]).encode()).hexdigest()
    if provider == "jira":
        payload = {
            "fields": {
                "summary": title,
                "labels": [key],
                "priority": {"name": ("Highest", "High", "Medium", "Low", "Lowest")[rank - 1]},
            }
        }
    else:
        payload = {"short_description": title, "correlation_id": key, "priority": str(rank)}
    if remote is not None and (not isinstance(remote, str) or not remote.strip()):
        raise ValueError("invalid remote id")
    with db:
        db.execute("""CREATE TABLE IF NOT EXISTS ticket_links(
            correlation TEXT PRIMARY KEY, provider TEXT, tenant TEXT, remote TEXT,
            UNIQUE(provider,tenant,remote))""")
        created = db.execute(
            """INSERT INTO ticket_links VALUES(?,?,?,?)
            ON CONFLICT(correlation) DO NOTHING""",
            (key, provider, tenant, remote),
        ).rowcount
        if (
            remote
            and not db.execute(
                """UPDATE ticket_links SET remote=? WHERE correlation=?
                AND (remote IS NULL OR remote=?)""",
                (remote, key, remote),
            ).rowcount
        ):
            raise ValueError("conflicting receipt")
        bound = db.execute(
            "SELECT remote FROM ticket_links WHERE correlation=?", (key,)
        ).fetchone()[0]
    return {"create": bool(created and not bound), "remote": bound, "payload": payload}


def simulate_cycle(provider, outcomes):
    if provider not in PROVIDERS:
        raise ValueError("unknown provider")
    states = []
    online = False
    for outcome in outcomes:
        if type(outcome) is not bool:
            raise ValueError("expected simulated connectivity")
        if outcome != online:
            states.append(("reconnected" if states else "connected") if outcome else "disconnected")
            online = outcome
    return {
        "provider": provider,
        "simulated": True,
        "states": states,
        "complete": states == ["connected", "disconnected", "reconnected"],
    }


def missing_provider_evidence(records):
    """Validate report structure only. Each report covers one authorized test account."""
    missing = set(PROVIDERS)
    for row in records:
        if not isinstance(row, dict) or row.get("provider") not in PROVIDERS:
            continue
        account = row.get("account_ref")
        events = row.get("events")
        if (
            row.get("authorized_test_account") is not True
            or row.get("simulated") is not False
            or not isinstance(account, str)
            or not account.strip()
            or not isinstance(events, list)
            or len(events) != 3
        ):
            continue
        previous = -1
        receipts = set()
        for event, state in zip(events, ("connected", "disconnected", "reconnected"), strict=False):
            if not isinstance(event, dict):
                break
            timestamp, receipt = event.get("utc_ms"), event.get("receipt_ref")
            if (
                event.get("state") != state
                or event.get("account_ref") != account
                or type(timestamp) is not int
                or timestamp <= previous
                or not isinstance(receipt, str)
                or not receipt.strip()
                or receipt in receipts
            ):
                break
            receipts.add(receipt)
            previous = timestamp
        else:
            missing.discard(row["provider"])
    return missing
