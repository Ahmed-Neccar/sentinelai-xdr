"""Synthetic 409 feedback; no real controller or packet capture."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from live_sensor import ApiClient, SensorAuthorizationError  # noqa: E402


class StartFeedback(unittest.TestCase):
    def check(self, code):
        api = ApiClient.__new__(ApiClient)
        api.base_url = "https://offline.example.test"
        api.access_token = "synthetic-test-token"
        api.session = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(
            409, json={"error": {"code": code, "message": "Running session blocks start"}},
        )))
        with api.session, patch.object(api, "_sensor_proof", return_value={}), patch.object(
            api, "_before_send"
        ), self.assertRaises(SensorAuthorizationError) as exc:
            api.post("/api/v1/ingest/live/start", {})
        return str(exc.exception)

    def test_start_conflict_is_not_described_as_revoked_credentials(self):
        message = self.check("sensor_session_already_running")
        self.assertIn("409", message)
        self.assertIn("start", message)
        self.assertNotIn("no longer authorized", message)

    def test_other_authorization_errors_remain_explicit(self):
        self.assertIn("no longer authorized", self.check("sensor_key_mismatch"))
