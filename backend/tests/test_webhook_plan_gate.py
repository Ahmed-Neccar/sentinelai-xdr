"""Notification plan checks with in-memory rows and a never-network sender."""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID

from app.api.v1 import notifications as api
from app.core import licensing
from app.core.errors import AppError
from app.notifications import health, service

SITE, CHANNEL, ACTOR = UUID(int=1), UUID(int=2), UUID(int=3)
NOW = datetime(2027, 1, 1, tzinfo=UTC)
WEBHOOK_KINDS = ("webhook", "slack", "teams")


def denied():
    return AppError(403, "plan_feature_denied", "Feature not available")


def channel(kind="webhook", enabled=True):
    return SimpleNamespace(
        id=CHANNEL, organization_id=SITE, kind=kind, enabled=enabled,
        min_severity="high", last_error=None, target_encrypted="inert fixture",
        include_summary=False, last_success_at=None,
    )


class WebhookPlanGateTests(TestCase):
    def setUp(self):
        self.actor = SimpleNamespace(id=ACTOR, organization_id=SITE)
        self.db = Mock()
        self.request = Mock()

    def test_create_denied_before_db_or_encrypt_for_webhook_kinds(self):
        for kind in WEBHOOK_KINDS:
            with (
                self.subTest(kind=kind),
                patch.object(api, "require_plan_feature", side_effect=denied()) as gate,
                patch.object(api, "encrypt_credentials") as encrypt,
            ):
                payload = api.ChannelInput(
                    name="synthetic fixture", kind=kind,
                    target={"url": "https://fixture.example/test"},
                )
                with self.assertRaises(AppError) as error:
                    api.create_channel(payload, self.db, self.actor, self.request)
                self.assertEqual(error.exception.code, "plan_feature_denied")
                gate.assert_called_once_with(self.db, SITE, "webhook")
                encrypt.assert_not_called()
                self.assertEqual(self.db.mock_calls, [])

    def test_existing_webhook_cannot_be_enabled_or_test_queued_after_downgrade(self):
        for kind in WEBHOOK_KINDS:
            row = channel(kind, enabled=False)
            with (
                self.subTest(kind=kind),
                patch.object(api, "_get", return_value=row),
                patch.object(api, "require_plan_feature", side_effect=denied()) as gate,
            ):
                with self.assertRaises(AppError):
                    api.update_channel(
                        CHANNEL, api.ChannelUpdate(enabled=True),
                        self.db, self.actor, self.request,
                    )
                self.assertFalse(row.enabled)
                row.enabled = True
                with self.assertRaises(AppError):
                    api.queue_test(CHANNEL, self.db, self.actor, self.request)
                self.assertEqual(gate.call_count, 2)
                self.assertEqual(self.db.mock_calls, [])

    def test_disable_remains_available_for_existing_webhook(self):
        row = channel()
        with (
            patch.object(api, "_get", return_value=row),
            patch.object(api, "require_plan_feature") as gate,
            patch.object(api, "write_audit"),
            patch.object(api, "client_ip", return_value=None),
            patch.object(api, "_view", return_value={"enabled": False}),
        ):
            result = api.update_channel(
                CHANNEL, api.ChannelUpdate(enabled=False),
                self.db, self.actor, self.request,
            )
        self.assertFalse(row.enabled)
        self.assertEqual(result, {"enabled": False})
        gate.assert_not_called()
        self.db.commit.assert_called_once_with()

    def test_automatic_enqueue_denied_before_insert_or_add(self):
        for kind in WEBHOOK_KINDS:
            row = channel(kind)
            self.db.scalars.return_value.all.return_value = [row]
            detection = SimpleNamespace(id=UUID(int=4), severity="high")
            with (
                self.subTest(kind=kind),
                patch.object(service, "require_plan_feature", side_effect=denied()) as gate,
                patch.object(service, "pg_insert") as insert,
            ):
                self.assertEqual(service.enqueue_detection_notifications(self.db, detection), 0)
                self.assertEqual(
                    service.enqueue_response_notifications(self.db, {"title": "test"}), 0
                )
                gate.assert_called_with(self.db, SITE, "webhook")
                self.assertEqual(gate.call_count, 2)
                insert.assert_not_called()
                self.db.add.assert_not_called()
                self.db.commit.assert_not_called()

    def test_health_enqueue_filters_denied_channel_before_reporting(self):
        self.db.scalars.return_value = [channel()]
        with (
            patch.object(service, "require_plan_feature", side_effect=denied()) as gate,
            patch.object(health, "silent_sensors") as sensors,
            patch.object(health, "failing_connectors") as connectors,
        ):
            self.assertEqual(health.queue_health_alerts(self.db, NOW), 0)
        gate.assert_called_once_with(self.db, SITE, "webhook")
        sensors.assert_not_called()
        connectors.assert_not_called()
        self.db.add.assert_not_called()

    def test_pending_webhook_is_rechecked_before_message_or_transport(self):
        for kind in WEBHOOK_KINDS:
            row = channel(kind)
            delivery = SimpleNamespace(
                channel_id=CHANNEL, created_at=NOW, attempts=0,
                status="pending", last_error=None,
            )
            self.db.scalar.return_value = delivery
            self.db.get.return_value = row
            sender = Mock(side_effect=AssertionError("No real send"))
            with (
                self.subTest(kind=kind),
                patch.object(service, "require_plan_feature", side_effect=denied()) as gate,
                patch.object(service, "_message_for") as message,
                patch.object(service, "decrypt_credentials") as decrypt,
            ):
                result = service.deliver_pending(self.db, limit=1, sender=sender, now=NOW)
            gate.assert_called_once_with(self.db, SITE, "webhook")
            message.assert_not_called()
            decrypt.assert_not_called()
            sender.assert_not_called()
            self.assertEqual(delivery.status, "dropped")
            self.assertEqual(delivery.last_error, "Webhook disabled by plan")
            self.assertEqual(result, {"sent": 0, "retry": 0, "failed": 0, "dropped": 1})

    def test_allowed_pending_webhook_reaches_only_injected_sender(self):
        row = channel()
        delivery = SimpleNamespace(
            channel_id=CHANNEL, created_at=NOW, attempts=0,
            status="pending", last_error=None, sent_at=None,
        )
        self.db.scalar.return_value = delivery
        self.db.get.return_value = row
        sender = Mock()
        payload, target = {"title": "synthetic fixture"}, {"fixture": "not a destination"}
        with (
            patch.object(service, "require_plan_feature") as gate,
            patch.object(service, "_message_for", return_value=payload),
            patch.object(service, "decrypt_credentials", return_value=target),
        ):
            result = service.deliver_pending(self.db, limit=1, sender=sender, now=NOW)
        gate.assert_called_once_with(self.db, SITE, "webhook")
        sender.assert_called_once_with("webhook", target, payload)
        self.assertEqual(delivery.status, "sent")
        self.assertEqual(result["sent"], 1)

    def test_other_notification_types_are_not_webhook_gated(self):
        with patch.object(service, "require_plan_feature") as gate:
            for kind in ("email", "telegram"):
                self.assertTrue(service.webhook_channel_allowed(self.db, channel(kind)))
        gate.assert_not_called()

    def test_actual_policy_with_inert_entitlement_and_injected_sender(self):
        for plan, write, allowed in (
            ("Starter", True, False),
            ("Professional", True, True),
            ("Enterprise", True, True),
            ("Professional", False, False),
        ):
            for kind in WEBHOOK_KINDS:
                db = Mock()
                row = channel(kind)
                delivery = SimpleNamespace(
                    channel_id=CHANNEL, created_at=NOW, attempts=0,
                    status="pending", last_error=None, sent_at=None,
                )
                db.scalar.return_value = delivery
                db.get.return_value = row
                sender = Mock()
                with (
                    self.subTest(plan=plan, write=write, kind=kind),
                    patch.object(licensing, "configured", return_value=True),
                    patch.object(licensing, "status", return_value={"plan": plan, "write": write}),
                    patch.object(service, "_message_for", return_value={"title": "fixture"}),
                    patch.object(service, "decrypt_credentials", return_value={}) as decrypt,
                ):
                    result = service.deliver_pending(db, limit=1, sender=sender, now=NOW)
                if allowed:
                    sender.assert_called_once_with(kind, {}, {"title": "fixture"})
                    self.assertEqual(result["sent"], 1)
                else:
                    sender.assert_not_called()
                    decrypt.assert_not_called()
                    self.assertEqual(result["dropped"], 1)

    def test_unconfigured_local_lab_preserves_mock_delivery(self):
        row = channel()
        delivery = SimpleNamespace(
            channel_id=CHANNEL, created_at=NOW, attempts=0,
            status="pending", last_error=None, sent_at=None,
        )
        self.db.scalar.return_value = delivery
        self.db.get.return_value = row
        sender = Mock()
        with (
            patch.object(licensing, "configured", return_value=False),
            patch.object(licensing, "status") as status,
            patch.object(service, "_message_for", return_value={"title": "fixture"}),
            patch.object(service, "decrypt_credentials", return_value={}),
        ):
            counts = service.deliver_pending(self.db, limit=1, sender=sender, now=NOW)
        status.assert_not_called()
        sender.assert_called_once_with("webhook", {}, {"title": "fixture"})
        self.assertEqual(counts["sent"], 1)

    def test_unexpected_entitlement_failure_never_reaches_transport(self):
        self.db.scalar.return_value = SimpleNamespace(
            channel_id=CHANNEL, created_at=NOW, attempts=0,
            status="pending", last_error=None,
        )
        self.db.get.return_value = channel()
        sender = Mock()
        with (
            patch.object(licensing, "configured", return_value=True),
            patch.object(licensing, "status", side_effect=RuntimeError("fixture failure")),
            patch.object(service, "_message_for") as message,
            patch.object(service, "decrypt_credentials") as decrypt,
        ):
            with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                service.deliver_pending(self.db, limit=1, sender=sender, now=NOW)
        message.assert_not_called()
        decrypt.assert_not_called()
        sender.assert_not_called()
        self.db.commit.assert_not_called()
