"""Offline commercial integration checks. No network clients or credentials."""

import hashlib
import json
from datetime import UTC, datetime
from email.message import EmailMessage
from ipaddress import ip_address

from app.ingestion.parsers import ADAPTERS, RowError
from app.ingestion.schema import NormalizedEventV1


class PassiveBatch:
    """Caller owns the SQLite connection and retains original files for repair."""

    def __init__(self, db):
        self.db = db
        db.execute("""CREATE TABLE IF NOT EXISTS passive_rejects(
            id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, line INTEGER,
            digest TEXT, reason TEXT)""")

    def ingest(self, source, lines):
        if source not in ("zeek_json", "suricata_eve", "docker_events", "kubernetes_audit"):
            raise ValueError("unsupported source")
        for number, line in enumerate(lines, 1):
            try:
                event = self._parse(source, number, line)
            except (RowError, ValueError, TypeError, OverflowError, OSError, RecursionError) as exc:
                with self.db:
                    self.db.execute(
                        "INSERT INTO passive_rejects(source,line,digest,reason) VALUES(?,?,?,?)",
                        (
                            source,
                            number,
                            hashlib.sha256(line.encode()).hexdigest(),
                            type(exc).__name__,
                        ),
                    )
            else:
                yield event

    @staticmethod
    def _parse(source, number, line):
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError("expected object")
        if source in ("docker_events", "kubernetes_audit"):
            return NormalizedEventV1.model_validate(ADAPTERS[source](row, number))
        if source == "suricata_eve":
            kind = row.get("event_type")
            if not isinstance(kind, str) or not kind.strip() or len(kind) > 118:
                raise ValueError("invalid EVE type")
            if kind == "alert" and not isinstance(row.get("alert"), dict):
                raise ValueError("missing alert")
            fields = row
            keys = ("src_ip", "dest_ip", "src_port", "dest_port")
        else:
            if type(row.get("ts")) in (int, float):
                row["ts"] = datetime.fromtimestamp(row["ts"], UTC).isoformat()
            fields = row.get("id", {})
            if not isinstance(fields, dict):
                raise ValueError("invalid connection")
            fields = {**{k[3:]: v for k, v in row.items() if k.startswith("id.")}, **fields}
            keys = ("orig_h", "resp_h", "orig_p", "resp_p")
            for key in ("orig_bytes", "resp_bytes"):
                value = row.get(key, 0)
                if type(value) is not int or value < 0:
                    raise ValueError("invalid bytes")
        for key in keys[:2]:
            if key in fields:
                ip_address(str(fields[key]))
        for key in keys[2:]:
            if key in fields and (type(fields[key]) is not int or not 0 <= fields[key] <= 65535):
                raise ValueError("invalid port")
        return NormalizedEventV1.model_validate(ADAPTERS[source](row, number))

    def replay(self, ticket, corrected_line):
        with self.db:
            row = self.db.execute(
                "SELECT source,line FROM passive_rejects WHERE id=?", (ticket,)
            ).fetchone()
            if not row:
                raise KeyError(ticket)
            event = self._parse(*row, corrected_line)
            if not self.db.execute("DELETE FROM passive_rejects WHERE id=?", (ticket,)).rowcount:
                raise KeyError(ticket)
            return event


def enrich_ip(address, snapshots, *, share=False, lookup=None):
    """Consume local provider JSON indexed by provider and canonical IP."""
    ip = str(ip_address(address))
    result = {}
    for provider in ("misp", "virustotal", "abuseipdb"):
        data = snapshots.get(provider, {}).get(ip)
        if data is None and share is True and lookup:
            data = lookup(provider, ip)
        if data is None:
            result[provider] = None
            continue
        if provider == "misp":
            count = sum(a["value"] == ip for a in data["response"]["Attribute"])
            metric = "matches"
        elif provider == "virustotal":
            count = data["data"]["attributes"]["last_analysis_stats"]["malicious"]
            metric = "malicious"
        else:
            count = data["data"]["abuseConfidenceScore"]
            metric = "confidence"
        if type(count) is not int or count < 0 or (provider == "abuseipdb" and count > 100):
            raise ValueError("invalid score")
        result[provider] = {metric: count}
    return result


def simulate_notification(db, channel, sandbox):
    message = "SentinelAI XDR test"
    if channel == "email":
        mail = EmailMessage()
        mail["Subject"] = message
        mail["To"] = "operator@example.invalid"
        mail.set_content(message)
        payload = mail.as_bytes()
    elif channel == "teams":
        payload = {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "type": "AdaptiveCard",
                        "version": "1.2",
                        "body": [{"type": "TextBlock", "text": message}],
                    },
                }
            ],
        }
    elif channel in ("slack", "telegram"):
        payload = {"text": message}
        if channel == "telegram":
            payload["chat_id"] = "0"
    else:
        raise ValueError("unsupported channel")
    db.execute("""CREATE TABLE IF NOT EXISTS simulated_delivery(
        created TEXT DEFAULT CURRENT_TIMESTAMP, channel TEXT, status TEXT, error TEXT)""")
    try:
        code = sandbox(channel, payload)
        if type(code) is not int or not 100 <= code <= 599:
            error = "invalid_response"
        else:
            error = None if 200 <= code < 300 else f"status_{code}"
    except Exception:
        error = "transport_error"
    status = "delivered" if error is None else "failed"
    with db:
        db.execute(
            "INSERT INTO simulated_delivery(channel,status,error) VALUES(?,?,?)",
            (channel, status, error),
        )
    return status
