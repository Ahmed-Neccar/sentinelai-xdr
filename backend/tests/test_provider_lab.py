import json
import sqlite3
import unittest

from app.connectors.offline_integrations import PassiveBatch
from app.connectors.provider_lab import PROVIDERS, simulate_cycle, ticket


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)

    def test_tickets(self):
        for provider in ("jira", "servicenow"):

            def submit(tenant="a", remote=None, provider=provider):
                return ticket(self.db, provider, tenant, "42", "Alert", "high", remote)

            first = submit()
            self.assertTrue(first["create"])
            payload = first["payload"]
            if provider == "jira":
                self.assertEqual(payload["fields"]["priority"]["name"], "High")
            else:
                self.assertEqual(payload["priority"], "2")
            self.assertFalse(submit()["create"])
            self.assertFalse(submit(remote="INC1")["create"])
            self.assertEqual(submit()["remote"], "INC1")
            self.assertTrue(submit("b")["create"])
            with self.assertRaises(ValueError):
                submit(remote="INC2")
            self.assertEqual(submit()["remote"], "INC1")

    def test_audit(self):
        batch = PassiveBatch(self.db)
        for source, row, kind in [
            (
                "docker_events",
                dict(
                    Actor={"ID": "abc"}, Action="exec_create: private", timeNano=1700000000123456789
                ),
                "docker.container.exec_create",
            ),
            (
                "kubernetes_audit",
                dict(
                    auditID="123",
                    stage="ResponseComplete",
                    verb="get",
                    requestReceivedTimestamp="2026-01-01T00:00:00Z",
                    responseStatus={"code": 403},
                    objectRef={"resource": "pods"},
                    requestObject={"data": "private"},
                ),
                "kubernetes.get",
            ),
        ]:
            line = json.dumps(row)
            (event,) = batch.ingest(source, ["{}", line])
            self.assertEqual(event.event_type, kind)
            self.assertNotIn("private", event.model_dump_json())
            (reject,) = self.db.execute("SELECT id FROM passive_rejects").fetchone()
            self.assertEqual(batch.replay(reject, line), event)
            if source == "kubernetes_audit":
                self.assertEqual(event.severity, "medium")
                row["stage"] = "RequestReceived"
                (other,) = batch.ingest(source, [json.dumps(row)])
                self.assertNotEqual(event.dedup_key, other.dedup_key)
            else:
                self.assertEqual(event.event_time.microsecond, 123456)

    def test_cycle(self):
        for provider in PROVIDERS:
            with self.subTest(provider=provider):
                result = simulate_cycle(provider, [True, False, False, True])
                self.assertTrue(result["complete"] and result["simulated"])
                self.assertFalse(simulate_cycle(provider, [True, False])["complete"])


class ProviderEvidenceTests(unittest.TestCase):
    def test_all_audit_sources_require_independent_evidence(self):
        from app.connectors.audit_export import ADAPTERS
        from app.connectors.provider_lab import missing_provider_evidence

        self.assertEqual(len(PROVIDERS), len(set(PROVIDERS)))
        self.assertTrue(set(ADAPTERS) <= missing_provider_evidence([]))

    def test_external_report_shape(self):
        from app.connectors.provider_lab import missing_provider_evidence as missing

        self.assertEqual(missing([]), set(PROVIDERS))
        for provider in PROVIDERS:
            simulation = simulate_cycle(provider, [True, False, True])
            events = [
                dict(state=s, utc_ms=i, account_ref="fixture", receipt_ref=str(i))
                for i, s in enumerate(simulation["states"])
            ]
            row = dict(
                simulation, authorized_test_account=True, account_ref="fixture", events=events
            )
            self.assertIn(provider, missing([row]))
            row["simulated"] = False
            self.assertEqual(missing([row]), set(PROVIDERS) - {provider})
            self.assertIn(provider, missing([dict(row, authorized_test_account=False)]))
            for change in (
                dict(account_ref="other"),
                dict(utc_ms=0),
                dict(receipt_ref="0"),
                dict(state="connected"),
            ):
                self.assertIn(
                    provider,
                    missing([dict(row, events=[events[0], dict(events[1], **change), events[2]])]),
                )
