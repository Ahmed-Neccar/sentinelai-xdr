"""Synthetic spool write-failure and live ACK reconciliation regressions (#186)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import live_sensor as sensor  # noqa: E402


class DeliveryIntegrity(unittest.TestCase):
    def test_failed_new_write_preserves_existing_full_queue(self):
        for operation in ("fsync", "replace"):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                with patch.object(sensor, "SPOOL_MAX_FILES", 1):
                    previous = sensor.spool_events(root, [{"dedup_key": "old"}])
                    content = previous.read_bytes()
                    with patch.object(sensor.os, operation, side_effect=OSError("synthetic failure")):
                        with self.assertRaises(OSError):
                            sensor.spool_events(root, [{"dedup_key": "new"}])
                    self.assertEqual(previous.read_bytes(), content)
                    self.assertEqual(list(root.glob("unsent-*.json")), [previous])
                    new = sensor.spool_events(root, [{"dedup_key": "new"}])
                    self.assertFalse(previous.exists())
                    self.assertEqual(list(root.glob("unsent-*.json")), [new])

    @staticmethod
    def client(handler):
        api = sensor.ApiClient.__new__(sensor.ApiClient)
        api.base_url = "https://sensor.example.test"
        api.session = httpx.Client(transport=httpx.MockTransport(handler))
        api.access_token = "synthetic-test-token"
        return api

    def test_incomplete_ack_keeps_spool_and_duplicate_ack_reconciles_after_restart(self):
        events = [{"dedup_key": "one"}, {"dedup_key": "two"}]
        sent = []
        def handler(request):
            sent.extend(json.loads(request.content)["events"])
            return httpx.Response(200, json={"accepted": 1, "duplicates": 0, "quarantined": 0})
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            saved = sensor.spool_events(root, events)
            before = saved.read_bytes()
            api = self.client(handler)
            with api.session, patch.object(api, "_sensor_proof", return_value={}), patch.object(
                api, "_before_send"
            ):
                self.assertEqual(sensor.replay_spool(api, "old", root, 2), 0)
            self.assertEqual(saved.read_bytes(), before)
            self.assertEqual(sent, events)
            # Synthetic server has already stored both IDs; a new session accounts for them.
            retry = self.client(lambda _: httpx.Response(200, json={
                "accepted": 0, "duplicates": 2, "quarantined": 0,
            }))
            with retry.session, patch.object(retry, "_sensor_proof", return_value={}), patch.object(
                retry, "_before_send"
            ):
                self.assertEqual(sensor.replay_spool(retry, "new", root, 2), 2)
            self.assertFalse(saved.exists())

    def test_malformed_ack_is_retryable_not_confirmed(self):
        responses = [
            httpx.Response(200, json={}),
            httpx.Response(200, json=[]),
            httpx.Response(200, content=b"not JSON"),
            httpx.Response(200, json={"accepted": True, "duplicates": 0, "quarantined": 0}),
            httpx.Response(200, json={"accepted": 2, "duplicates": -1, "quarantined": 0}),
            httpx.Response(200, json={"accepted": 2, "duplicates": 0, "quarantined": 0}),
            httpx.Response(302, json={"accepted": 1, "duplicates": 0, "quarantined": 0}),
        ]
        for response in responses:
            with self.subTest(body=response.content):
                api = self.client(lambda _: response)
                with api.session, patch.object(api, "_sensor_proof", return_value={}), patch.object(
                    api, "_before_send"
                ), self.assertRaises(RuntimeError) as error:
                    api.post("/api/v1/ingest/live/lab/events", {"events": [{"dedup_key": "one"}]})
                self.assertNotIsInstance(error.exception, sensor.SensorAuthorizationError)

    def test_complete_ack_including_quarantine_is_accounted_not_retried(self):
        ack = {"accepted": 1, "duplicates": 1, "quarantined": 1, "detections_created": 0}
        api = self.client(lambda _: httpx.Response(200, json=ack))
        with api.session, patch.object(api, "_sensor_proof", return_value={}), patch.object(
            api, "_before_send"
        ):
            self.assertEqual(api.post("/api/v1/ingest/live/lab/events", {
                "events": [{"dedup_key": key} for key in ("one", "two", "three")],
            }), ack)

    def test_lost_response_and_new_session_preserve_identical_dedup_keys(self):
        events = [{"dedup_key": key} for key in ("one", "two", "three")]
        stored = set()
        def lose_response(request):
            stored.update(event["dedup_key"] for event in json.loads(request.content)["events"])
            raise httpx.ReadTimeout("synthetic lost ACK", request=request)

        def acknowledge(request):
            keys = [event["dedup_key"] for event in json.loads(request.content)["events"]]
            duplicates = sum(key in stored for key in keys)
            stored.update(keys)
            return httpx.Response(200, json={
                "accepted": len(keys) - duplicates, "duplicates": duplicates, "quarantined": 0,
            })

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            saved = sensor.spool_events(root, events)
            old = self.client(lose_response)
            with old.session, patch.object(old, "_sensor_proof", return_value={}), patch.object(
                old, "_before_send"
            ):
                self.assertEqual(sensor.replay_spool(old, "old", root, 2), 0)
            self.assertEqual(len(stored), 2)
            self.assertTrue(saved.exists())
            new = self.client(acknowledge)
            with new.session, patch.object(new, "_sensor_proof", return_value={}), patch.object(
                new, "_before_send"
            ):
                self.assertEqual(sensor.replay_spool(new, "new", root, 2), 3)
            self.assertEqual(stored, {"one", "two", "three"})
            self.assertFalse(saved.exists())

    def test_renewed_session_requires_a_complete_ack(self):
        calls = []
        def handler(request):
            calls.append(request.url.path)
            if request.url.path.endswith("/refresh"):
                return httpx.Response(200, json={"access_token": "renewed-test"})
            if request.headers["Authorization"] == "Bearer synthetic-test-token":
                return httpx.Response(401)
            return httpx.Response(200, json={"accepted": 1, "duplicates": 0, "quarantined": 0})

        api = self.client(handler)
        path = "/api/v1/ingest/live/lab/events"
        with api.session, patch.object(api, "_sensor_proof", return_value={}), patch.object(
            api, "_before_send"
        ):
            self.assertEqual(api.post(path, {"events": [{"dedup_key": "one"}]})["accepted"], 1)
        self.assertEqual(calls, [path, "/api/v1/auth/refresh", path])
