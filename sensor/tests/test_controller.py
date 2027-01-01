import http.client
import json
import os
import socket
import struct
import sys
import threading
from http.server import HTTPServer
from pathlib import Path

import pytest

# controller imports its sibling modules by bare name, as it does when run as a script.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import controller  # noqa: E402
import controller_auth  # noqa: E402
from controller import ControllerHandler, read_project_credentials  # noqa: E402

GOOD_ORIGIN = "http://127.0.0.1:8080"
GOOD_HOST = "127.0.0.1:8765"


class FakeSupervisor:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.error: Exception | None = None

    def _record(self, name: str, payload: dict | None = None) -> dict:
        if self.error is not None:
            raise self.error
        self.calls.append((name, payload or {}))
        return {"called": name}

    def status(self) -> dict:
        return {"running": False}

    def start(self, payload: dict) -> dict:
        return self._record("start", payload)

    def stop(self) -> dict:
        return self._record("stop")

    def start_discovery(self, payload: dict) -> dict:
        return self._record("start_discovery", payload)

    def stop_discovery(self) -> dict:
        return self._record("stop_discovery")

    def discovery_status(self) -> dict:
        return {"state": "idle"}


@pytest.fixture
def server():
    httpd = HTTPServer(("127.0.0.1", 0), ControllerHandler)
    httpd.peer_authorizer = lambda _peer, _local: True
    httpd.command_approver = lambda _path, _payload: True
    httpd.supervisor = FakeSupervisor()  # type: ignore[attr-defined]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def call(server, method: str, path: str, *, origin=GOOD_ORIGIN, host=GOOD_HOST, body=b"", headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    connection.putrequest(method, path, skip_host=True)
    if host is not None:
        connection.putheader("Host", host)
    if origin is not None:
        connection.putheader("Origin", origin)
    connection.putheader("Content-Length", str(len(body)))
    for key, value in (headers or {}).items():
        connection.putheader(key, value)
    connection.endheaders(body)
    response = connection.getresponse()
    payload = response.read()
    connection.close()
    return response.status, dict(response.getheaders()), (json.loads(payload) if payload else None)


@pytest.mark.parametrize(
    ("origin", "host"),
    [
        (None, GOOD_HOST),
        ("http://evil.example", GOOD_HOST),
        ("https://localhost:8443", GOOD_HOST),
        (GOOD_ORIGIN, "evil.example:8765"),
        (GOOD_ORIGIN, "127.0.0.1:9999"),
        (GOOD_ORIGIN, None),
    ],
)
def test_only_the_local_panel_origin_and_host_are_accepted(server, origin, host) -> None:
    for method, path in (("GET", "/status"), ("POST", "/capture/start"), ("OPTIONS", "/status")):
        status, _, body = call(server, method, path, origin=origin, host=host, body=b"{}" if method == "POST" else b"")
        assert status == 403, (method, origin, host)
        assert body == {"error": "Local SentinelAI origin required."}
    assert server.supervisor.calls == []  # nothing was started


def test_preflight_and_reads_for_the_panel(server) -> None:
    status, headers, _ = call(server, "OPTIONS", "/capture/start")
    assert status == 204
    assert headers["Access-Control-Allow-Origin"] == GOOD_ORIGIN
    assert headers["Access-Control-Allow-Private-Network"] == "true"
    assert call(server, "GET", "/status")[2] == {"running": False}
    assert call(server, "GET", "/network-scan/status")[2] == {"state": "idle"}
    status, headers, body = call(server, "GET", "/nope")
    assert status == 404 and headers["Cache-Control"] == "no-store"


def test_post_routes_reach_the_supervisor_with_the_payload(server) -> None:
    payload = json.dumps({"interface": "Wi-Fi", "enforce_blocks": True}).encode()
    status, _, body = call(server, "POST", "/capture/start", body=payload)
    assert status == 200 and body == {"called": "start"}
    assert call(server, "POST", "/capture/stop", body=b"")[2] == {"called": "stop"}
    assert call(server, "POST", "/network-scan/start", body=b'{"target": "192.168.1.0/24"}')[0] == 202
    assert call(server, "POST", "/network-scan/stop", body=b"{}")[2] == {"called": "stop_discovery"}
    assert call(server, "POST", "/unknown", body=b"{}")[0] == 404
    assert server.supervisor.calls[0] == ("start", {"interface": "Wi-Fi", "enforce_blocks": True})


def test_bad_requests_are_refused_without_reaching_the_supervisor(server) -> None:
    assert call(server, "POST", "/capture/start", body=b"x" * 5000)[0] == 413
    assert call(server, "POST", "/capture/start", body=b"not json")[0] == 400
    assert call(server, "POST", "/capture/start", body=b"[1, 2]")[0] == 400
    assert server.supervisor.calls == []


def test_errors_map_to_status_codes(server) -> None:
    server.supervisor.error = ValueError("Choose an active network adapter first.")
    assert call(server, "POST", "/capture/start", body=b"{}")[0] == 400
    server.supervisor.error = RuntimeError("The sensor is already running on this computer.")
    status, _, body = call(server, "POST", "/capture/start", body=b"{}")
    assert status == 409 and "already running" in body["error"]
    server.supervisor.error = KeyError("boom")
    status, _, body = call(server, "POST", "/capture/stop", body=b"{}")
    assert status == 500 and len(body["error"]) < 260


def test_project_credentials_are_read_from_env_without_being_exposed(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(controller, "PROJECT_ROOT", tmp_path)
    with pytest.raises(RuntimeError, match=".env file is missing"):
        read_project_credentials()
    env = tmp_path / ".env"
    env.write_text(
        "# comment\n"
        "SECRET_KEY=not-the-sensor\n"
        'SENTINEL_SENSOR_EMAIL="sensor@example.test"\n'
        "SENTINEL_SENSOR_PASSWORD='p@ss=word'\n",
        encoding="utf-8-sig",
    )
    assert read_project_credentials() == ("sensor@example.test", "p@ss=word")
    env.write_text("SENTINEL_SENSOR_EMAIL=sensor@example.test\n", encoding="utf-8")
    with pytest.raises(RuntimeError) as error:
        read_project_credentials()
    assert "SENTINEL_SENSOR_PASSWORD" in str(error.value)

@pytest.mark.parametrize("path", ["/capture/start", "/capture/stop", "/network-scan/start", "/network-scan/stop"])
def test_origin_and_host_are_not_local_identity(server, path) -> None:
    server.peer_authorizer = lambda _peer, _local: False
    server.command_approver = lambda _path, _payload: True
    assert call(server, "POST", path, body=b"{}")[0] == 403
    assert server.supervisor.calls == []


def test_same_user_without_operator_approval_cannot_control_sensor(server) -> None:
    server.peer_authorizer = lambda _peer, _local: True
    server.command_approver = lambda _path, _payload: False
    assert call(server, "POST", "/capture/stop", body=b"{}")[0] == 403
    assert server.supervisor.calls == []

def test_missing_or_failed_os_check_fails_closed(server) -> None:
    del server.peer_authorizer
    assert call(server, "GET", "/status")[0] == 403
    assert call(server, "POST", "/capture/stop")[0] == 403

    def unavailable(_peer, _local):
        raise OSError("identity unavailable")

    server.peer_authorizer = unavailable
    assert call(server, "GET", "/status")[0] == 403
    assert call(server, "POST", "/capture/stop")[0] == 403
    assert server.supervisor.calls == []


def test_approval_not_reused_after_peer_disconnect(server) -> None:
    outcomes = iter([True, False])
    server.peer_authorizer = lambda _peer, _local: next(outcomes)
    server.command_approver = lambda _path, _payload: True
    assert call(server, "POST", "/capture/stop")[0] == 403
    assert server.supervisor.calls == []


def test_windows_owner_lookup_accepts_only_unique_established_peer() -> None:
    local = ("127.0.0.1", 8765)
    peer = ("127.0.0.1", 41111)
    addr = struct.unpack("=I", socket.inet_aton(peer[0]))[0]

    def row(state, pid, port=peer[1]):
        return struct.pack("=IIIIII", state, addr, socket.htons(port), addr, socket.htons(local[1]), pid)

    def table(*rows):
        return struct.pack("=I", len(rows)) + b"".join(rows)

    find = controller_auth._connection_owner
    assert find(table(row(5, 42), row(5, 43, 41112)), peer, local) == 42
    assert find(table(row(5, 42), row(5, 43)), peer, local) is None
    assert find(table(row(2, 42)), peer, local) is None
    assert find(table(row(5, 42))[:-1], peer, local) is None
    assert find(table(row(5, 42)), ("192.0.2.1", peer[1]), local) is None


@pytest.mark.parametrize(
    ("peer_identity", "owner_checks", "expected"),
    [
        (("synthetic-owner", 2), (99999, 99999), True),
        (("not-owner", 2), (99999, 99999), False),
        (("synthetic-owner", 3), (99999, 99999), False),
        (None, (99999, 99999), False),
        (("synthetic-owner", 2), (99999, None), False),
        (("synthetic-owner", 2), (None, None), False),
    ],
)
def test_windows_peer_identity_policy_mocked(monkeypatch, peer_identity, owner_checks, expected) -> None:
    owner = os.getpid()
    monkeypatch.setattr(controller_auth, "_is_windows", lambda: True)
    checks = iter(owner_checks)
    monkeypatch.setattr(controller_auth, "_tcp_client_pid", lambda *_: next(checks))
    monkeypatch.setattr(
        controller_auth, "_windows_process_identity",
        lambda pid: ("synthetic-owner", 2) if pid == owner else peer_identity,
    )
    assert controller_auth.authorize_windows_peer(("127.0.0.1", 41111), ("127.0.0.1", 8765)) is expected


def test_unsupported_os_denies_identity_and_commands(monkeypatch) -> None:
    monkeypatch.setattr(controller_auth, "_is_windows", lambda: False)
    assert not controller_auth.authorize_windows_peer(("127.0.0.1", 41111), ("127.0.0.1", 8765))
    assert not controller_auth.approve_windows_command("/capture/stop", {})


def test_operator_timeout_denies_and_late_approval_is_discarded(monkeypatch) -> None:
    release = threading.Event()
    started = threading.Event()
    prompt_lock = threading.Lock()
    monkeypatch.setattr(controller_auth, "_is_windows", lambda: True)
    monkeypatch.setattr(controller_auth, "_PROMPT_LOCK", prompt_lock)
    monkeypatch.setattr(controller_auth, "_APPROVAL_TIMEOUT", 0.05)

    def late_prompt(_description):
        started.set()
        release.wait(2)
        return True

    monkeypatch.setattr(controller_auth, "_prompt_windows_admin", late_prompt)
    try:
        assert not controller_auth.approve_windows_command("/capture/stop", {})
        assert started.wait(1)
        # Do not spawn additional dialogs while a stale prompt has not closed.
        assert not controller_auth.approve_windows_command("/capture/stop", {})
    finally:
        release.set()
        assert prompt_lock.acquire(timeout=2)
        prompt_lock.release()


def test_explicit_operator_approval_is_bound_to_command(monkeypatch) -> None:
    monkeypatch.setattr(controller_auth, "_is_windows", lambda: True)
    monkeypatch.setattr(controller_auth, "_PROMPT_LOCK", threading.Lock())
    descriptions = []

    def approve(description):
        descriptions.append(description)
        return True

    monkeypatch.setattr(controller_auth, "_prompt_windows_admin", approve)
    assert controller_auth.approve_windows_command("/capture/start", {"interface": "synthetic", "allow_isolation": True})
    assert "allow_isolation" in descriptions[0]
    assert "synthetic" in descriptions[0]
    assert not controller_auth.approve_windows_command("/unknown", {})
