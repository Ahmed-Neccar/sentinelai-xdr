import json
import os
import sys
from pathlib import Path

import pytest

# live_sensor imports its sibling modules by bare name, as it does when run as a script.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import live_sensor  # noqa: E402
from live_sensor import credentials_from_file  # noqa: E402


def _write_credentials(path, text, encoding="utf-8"):
    path.write_text(text, encoding=encoding)
    if os.name != "nt":
        path.chmod(0o600)


def test_reads_the_file_the_panel_downloads(tmp_path) -> None:
    path = tmp_path / "sensor-credentials.json"
    _write_credentials(
        path, json.dumps({"email": " sensor-lab-1a2b3c@sensors.local ", "password": "p" * 43, "name": "Lab"}),
    )
    assert credentials_from_file(path) == ("sensor-lab-1a2b3c@sensors.local", "p" * 43)
    # Windows editors often save with a byte-order mark.
    _write_credentials(path, json.dumps({"email": "a@b", "password": "x"}), "utf-8-sig")
    assert credentials_from_file(path) == ("a@b", "x")


@pytest.mark.parametrize(
    "content",
    ["", "not json", "[]", '{"email": "a@b"}', '{"email": "nope", "password": "x"}', '{"email": "a@b", "password": ""}'],
)
def test_bad_files_are_rejected_without_echoing_their_content(tmp_path, content: str) -> None:
    path = tmp_path / "sensor-credentials.json"
    _write_credentials(path, content)
    with pytest.raises(RuntimeError) as error:
        credentials_from_file(path)
    assert "sensor-credentials.json" in str(error.value)
    assert content == "" or content not in str(error.value)


def test_missing_file_is_reported(tmp_path) -> None:
    with pytest.raises(RuntimeError, match="cannot read"):
        credentials_from_file(tmp_path / "absent.json")


def test_permission_failure_blocks_reading(tmp_path, monkeypatch) -> None:
    path = tmp_path / "sensor-credentials.json"
    _write_credentials(path, json.dumps({"email": "a@b", "password": "x"}))
    calls = []

    def refused(filepath, **kwargs):
        calls.append((filepath, kwargs))
        raise PermissionError("synthetic security validation refusal")

    monkeypatch.setattr(live_sensor, "_open_secret", refused)
    with pytest.raises(RuntimeError, match="secure file permissions"):
        credentials_from_file(path)
    assert calls == [(path, {"harden_windows": True})]


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode contract")
def test_posix_overbroad_credentials_rejected(tmp_path) -> None:
    path = tmp_path / "credentials.json"
    path.write_text(json.dumps({"email": "a@b", "password": "x"}))
    path.chmod(0o644)
    with pytest.raises(RuntimeError, match="secure file permissions"):
        credentials_from_file(path)


@pytest.mark.skipif(os.name == "nt", reason="POSIX no-follow contract")
def test_posix_symlink_credentials_rejected(tmp_path) -> None:
    target = tmp_path / "target"
    _write_credentials(target, json.dumps({"email": "a@b", "password": "x"}))
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(RuntimeError, match="secure file permissions"):
        credentials_from_file(link)


def _key_path(tmp_path, monkeypatch):
    monkeypatch.setattr(live_sensor, "__file__", str(tmp_path / "live_sensor.py"))
    return tmp_path / "runtime" / "sensor-signing-key.pem"


def test_private_key_created_securely_and_persists(tmp_path, monkeypatch) -> None:
    path = _key_path(tmp_path, monkeypatch)
    _, public = live_sensor.get_or_create_sensor_key()
    with live_sensor._open_secret(path) as stream:
        original = stream.read()
    _, again = live_sensor.get_or_create_sensor_key()
    assert again == public
    with live_sensor._open_secret(path) as stream:
        assert stream.read() == original
    assert list(path.parent.iterdir()) == [path]
    if os.name != "nt":
        assert (path.stat().st_mode & 0o777) == 0o600


def test_existing_insecure_key_is_refused_not_replaced(tmp_path, monkeypatch) -> None:
    path = _key_path(tmp_path, monkeypatch)
    path.parent.mkdir()
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    path.write_bytes(pem)
    if os.name != "nt":
        path.chmod(0o644)
    with pytest.raises(RuntimeError, match="secure file permissions"):
        live_sensor.get_or_create_sensor_key()
    assert path.read_bytes() == pem


def test_atomic_publish_does_not_overwrite_existing_key(tmp_path) -> None:
    path = tmp_path / "key"
    live_sensor._publish_private_key(path, b"synthetic original")
    with pytest.raises(FileExistsError):
        live_sensor._publish_private_key(path, b"synthetic replacement")
    with live_sensor._open_secret(path) as stream:
        assert stream.read() == b"synthetic original"
    assert list(tmp_path.iterdir()) == [path]


def test_failed_sync_never_publishes_partial_key(tmp_path, monkeypatch) -> None:
    path = _key_path(tmp_path, monkeypatch)

    def fail_sync(fd):
        raise OSError("synthetic failure")

    monkeypatch.setattr(live_sensor.os, "fsync", fail_sync)
    with pytest.raises(RuntimeError, match="secure file permissions"):
        live_sensor.get_or_create_sensor_key()
    assert not path.exists()
    assert not list(path.parent.iterdir())



@pytest.mark.parametrize(
    ("mode", "owner", "links", "accepted"),
    [
        (0o100600, 1001, 1, True),
        (0o100644, 1001, 1, False),
        (0o100600, 1002, 1, False),
        (0o100600, 1001, 2, False),
        (0o010600, 1001, 1, False),
    ],
)
def test_posix_descriptor_contract_on_any_platform(monkeypatch, mode, owner, links, accepted) -> None:
    from io import BytesIO
    from types import SimpleNamespace

    calls = []
    stream = BytesIO()
    fake_os = SimpleNamespace(
        O_RDONLY=0, O_WRONLY=1, O_CREAT=2, O_EXCL=4, O_NOFOLLOW=8, O_NONBLOCK=16,
        open=lambda path, flags, mode: calls.append(("open", flags, mode)) or 7,
        getuid=lambda: 1001,
        geteuid=lambda: 1001,
        fstat=lambda fd: SimpleNamespace(st_mode=mode, st_uid=owner, st_nlink=links),
        fdopen=lambda fd, mode: calls.append(("fdopen", fd, mode)) or stream,
        close=lambda fd: calls.append(("close", fd)),
    )
    monkeypatch.setattr(live_sensor, "os", fake_os)
    if accepted:
        assert live_sensor._open_posix_secret(Path("synthetic"), create=True) is stream
        assert calls == [("open", 31, 0o600), ("fdopen", 7, "wb")]
    else:
        with pytest.raises(PermissionError):
            live_sensor._open_posix_secret(Path("synthetic"))
        assert calls == [("open", 24, 0o600), ("close", 7)]
