"""Offline payment sandbox. Use a dedicated SQLite file and synthetic signing key."""

import hashlib
import hmac
import json
import sqlite3
import time
from contextlib import contextmanager
from uuid import uuid4

PERIOD = 30 * 86400
PRICES = {"starter": 2500, "team": 9900}  # synthetic USD cents


def signature(key, timestamp, body):
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("invalid sandbox key")
    return hmac.digest(key, str(timestamp).encode() + b"." + body, "sha256").hex()


def simulate(key, invoice, outcome="paid", event_id=None, timestamp=None):
    stamp = int(time.time()) if timestamp is None else timestamp
    body = json.dumps(
        dict(invoice, outcome=outcome, event=event_id or uuid4().hex), sort_keys=True
    ).encode()
    return stamp, body, signature(key, stamp, body)


class SandboxBilling:
    def __init__(self, path, key, clock=time.time):
        signature(key, 0, b"")
        self.path, self.key, self.clock = path, key, clock
        with self.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS subscriptions(
                tenant TEXT PRIMARY KEY, plan TEXT, status TEXT, paid_until INTEGER)""")
            db.execute("""CREATE TABLE IF NOT EXISTS invoices(
                invoice TEXT PRIMARY KEY, tenant TEXT, amount INTEGER, currency TEXT,
                status TEXT)""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS one_open ON invoices(tenant)
                        WHERE status='open'""")
            db.execute("CREATE TABLE IF NOT EXISTS events(event TEXT PRIMARY KEY, digest TEXT)")

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    def issue(self, tenant, plan):
        if not isinstance(tenant, str) or not tenant.strip() or plan not in PRICES:
            raise ValueError("invalid subscription")
        with self.transaction() as db:
            db.execute(
                "INSERT OR IGNORE INTO subscriptions VALUES (?,?,'pending',0)", (tenant, plan)
            )
            sub = db.execute("SELECT * FROM subscriptions WHERE tenant=?", (tenant,)).fetchone()
            if (
                sub["plan"] != plan
                or sub["status"] == "cancelled"
                or sub["paid_until"] > self.clock()
            ):
                raise ValueError("subscription not due")
            db.execute(
                "INSERT OR IGNORE INTO invoices VALUES (?,?,?,'USD','open')",
                (uuid4().hex, tenant, PRICES[plan]),
            )
            return dict(
                db.execute(
                    """SELECT invoice,tenant,amount,currency FROM invoices
                                    WHERE tenant=? AND status='open'""",
                    (tenant,),
                ).fetchone()
            )

    def cancel(self, tenant):
        with self.transaction() as db:
            db.execute("UPDATE subscriptions SET status='cancelled' WHERE tenant=?", (tenant,))
            db.execute(
                "UPDATE invoices SET status='void' WHERE tenant=? AND status='open'", (tenant,)
            )

    def active(self, tenant):
        with self.transaction() as db:
            return bool(
                db.execute(
                    """SELECT 1 FROM subscriptions WHERE tenant=?
                AND status='active' AND paid_until>?""",
                    (tenant, int(self.clock())),
                ).fetchone()
            )

    def receive(self, stamp, body, mac):
        now = int(self.clock())
        if (
            type(stamp) is not int
            or abs(now - stamp) > 300
            or len(body) > 8192
            or not hmac.compare_digest(signature(self.key, stamp, body), mac)
        ):
            raise PermissionError("invalid notification")
        data = json.loads(body)
        fields = {"invoice", "tenant", "amount", "currency", "event", "outcome"}
        if (
            not isinstance(data, dict)
            or data.keys() != fields
            or type(data["amount"]) is not int
            or not all(isinstance(data[k], str) and data[k] for k in fields - {"amount"})
            or data["outcome"] not in ("paid", "failed")
        ):
            raise ValueError("invalid payload")
        digest = hashlib.sha256(body).hexdigest()
        with self.transaction() as db:
            old = db.execute("SELECT digest FROM events WHERE event=?", (data["event"],)).fetchone()
            if old:
                if old[0] != digest:
                    raise ValueError("event conflict")
                return "duplicate"
            row = db.execute(
                """SELECT status FROM invoices WHERE invoice=:invoice
                AND tenant=:tenant AND amount=:amount AND currency=:currency""",
                data,
            ).fetchone()
            if not row:
                raise ValueError("invoice mismatch")
            db.execute("INSERT INTO events VALUES (?,?)", (data["event"], digest))
            if row[0] != "open":
                return "ignored"
            if data["outcome"] == "failed":
                db.execute(
                    "UPDATE subscriptions SET status='past_due' WHERE tenant=?", (data["tenant"],)
                )
                return "failed"
            db.execute("UPDATE invoices SET status='paid' WHERE invoice=?", (data["invoice"],))
            db.execute(
                "UPDATE subscriptions SET status='active',paid_until=? WHERE tenant=?",
                (now + PERIOD, data["tenant"]),
            )
            return "paid"
