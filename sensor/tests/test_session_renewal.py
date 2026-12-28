import sys
from pathlib import Path

import httpx
import pytest

# live_sensor imports its sibling modules by bare name, as it does when run as a script.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from live_sensor import ApiClient, SensorAuthorizationError  # noqa: E402


def client_with(handler) -> tuple[ApiClient, list[str]]:
    """An ApiClient wired to a fake server, without creating key files or signing in."""
    calls: list[str] = []

    def recording(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return handler(request)

    api = ApiClient.__new__(ApiClient)
    api.base_url = "http://test"
    api.session = httpx.Client(transport=httpx.MockTransport(recording))
    api._email, api._password = "sensor@example.test", "not-a-real-password"
    api.access_token = "old-token"  # noqa: S105 - test value
    return api, calls


def token(value: str) -> httpx.Response:
    return httpx.Response(200, json={"access_token": value})


def test_refresh_is_used_when_the_server_accepts_it() -> None:
    api, calls = client_with(lambda request: token("refreshed"))
    api._renew_access()
    assert api.access_token == "refreshed"  # noqa: S105 - test value
    assert calls == ["/api/v1/auth/refresh"]


def test_signs_in_again_when_the_refresh_cookie_is_not_accepted() -> None:
    # A production server marks the refresh cookie Secure; over plain http the
    # client never sends it back, so refresh answers 401.
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/refresh"):
            return httpx.Response(401, json={"error": {"code": "unauthenticated"}})
        return token("signed-in-again")

    api, calls = client_with(handler)
    api._renew_access()
    assert api.access_token == "signed-in-again"  # noqa: S105 - test value
    assert calls == ["/api/v1/auth/refresh", "/api/v1/auth/login"]


def test_a_revoked_sensor_stops_instead_of_retrying_forever() -> None:
    api, calls = client_with(lambda request: httpx.Response(401, json={}))
    with pytest.raises(SensorAuthorizationError):
        api._renew_access()
    assert calls == ["/api/v1/auth/refresh", "/api/v1/auth/login"]
    assert api.access_token == "old-token"  # noqa: S105 - test value


def test_server_trouble_is_not_mistaken_for_revocation() -> None:
    api, _ = client_with(lambda request: httpx.Response(503))
    with pytest.raises(RuntimeError) as failure:
        api._renew_access()
    assert not isinstance(failure.value, SensorAuthorizationError)

    def throttled(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401) if request.url.path.endswith("/refresh") else httpx.Response(429)

    api, _ = client_with(throttled)
    with pytest.raises(RuntimeError) as failure:
        api._renew_access()
    assert not isinstance(failure.value, SensorAuthorizationError)


def test_revocation_after_refresh_stops_replay_and_preserves_spool(tmp_path, monkeypatch):
    from live_sensor import replay_spool, spool_events

    def handler(request):
        if request.url.path.endswith("/refresh"):
            return token("renewed")
        if request.headers["Authorization"] == "Bearer renewed":
            return httpx.Response(409, json={"error": {"code": "sensor_revoked"}})
        return httpx.Response(401)

    api, calls = client_with(handler)
    monkeypatch.setattr(api, "_sensor_proof", lambda path, body: {})
    saved = spool_events(tmp_path, [{"dedup_key": "one"}, {"dedup_key": "two"}])
    original = saved.read_bytes()
    with api.session, pytest.raises(SensorAuthorizationError):
        replay_spool(api, "lab", tmp_path, 1)
    endpoint = "/api/v1/ingest/live/lab/events"
    assert calls == [endpoint, "/api/v1/auth/refresh", endpoint]
    assert not api.replaying
    assert saved.read_bytes() == original


def test_closed_job_retains_events_for_new_session(tmp_path, monkeypatch):
    import queue
    import live_sensor as live

    def handler(request):
        if "/old/" in request.url.path:
            return httpx.Response(409, json={"error": {"code": "capture_not_running"}})
        return httpx.Response(202, json={"accepted": 1, "duplicates": 0, "quarantined": 0})

    api, calls = client_with(handler)
    monkeypatch.setattr(api, "_sensor_proof", lambda path, body: {})
    saved = live.spool_events(tmp_path, [{"dedup_key": "a"}])
    with api.session:
        with pytest.raises(live.CaptureEnded):
            live.replay_spool(api, "old", tmp_path, 1)
        assert saved.exists()
        pending = queue.SimpleQueue()
        pending.put({"dedup_key": "c"})
        batch = [{"dedup_key": "b"}]
        live.persist_pending(tmp_path, batch, pending, 1)
        assert not batch and pending.empty()
        assert live.replay_spool(api, "new", tmp_path, 1, max_seconds=0) == 1
        assert len(list(tmp_path.glob("unsent-*"))) == 2
        assert live.replay_spool(api, "new", tmp_path, 1) == 2
    assert len(calls) == 4
    assert not list(tmp_path.iterdir())


def test_budget_charges_refresh_retry_but_not_heartbeat(monkeypatch):
    import live_sensor as live

    def handler(request):
        if request.url.path.endswith("refresh"):
            return token("new")
        if request.headers["Authorization"] == "Bearer old-token":
            return httpx.Response(401)
        if request.url.path.endswith("/events"):
            return httpx.Response(202, json={"accepted": 1, "duplicates": 0, "quarantined": 0})
        return httpx.Response(202, json={})

    api, _ = client_with(handler)
    waits = []
    api.usage = live.ResourceWindow()
    monkeypatch.setattr(live.UploadBudget, "wait", lambda self, size: waits.append(size))
    monkeypatch.setattr(api, "_sensor_proof", lambda path, body: {})
    with api.session:
        api.post("/api/v1/ingest/live/lab/events", {"events": [{"id": 1}]})
        api.post("/api/v1/ingest/live/lab/heartbeat", {})
    assert len(waits) == 2 and waits[0] == waits[1] > 0
    assert api.usage.retries == 1
    assert api.usage.network == sum(waits) + 2


def test_budget_uses_larger_delay_without_accumulating_idle_credit(monkeypatch):
    import live_sensor as live
    from unittest.mock import Mock

    clock = Mock()
    monkeypatch.setattr(live, "time", clock)
    clock.monotonic.side_effect = [0, 20, 20.5, 20.6, 21]
    clock.process_time.side_effect = [0, 0, 0, 0.1, 0.1]
    budget = live.UploadBudget()
    budget.wait(56 << 10)
    budget.wait(10)
    assert [call.args[0] for call in clock.sleep.call_args_list] == pytest.approx([0.5, 0.4])
