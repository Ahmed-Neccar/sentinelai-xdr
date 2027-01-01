"""Passive host-interface flow sensor. Captures headers only; never sends packets."""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import ipaddress
import json
import os
import platform
import queue
import random
import shutil
import stat
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

try:
    from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP, conf, get_if_list
except ImportError as exc:
    raise SystemExit("Scapy is missing. Install sensor/requirements.txt and Npcap; see sensor/README.md.") from exc

from response_actions import BlockEnforcer, server_allows_enforcement, show_notice
from windows_security import WindowsSecurityLog

SENSOR_VERSION = "0.4.0"
_COUNTER_LOCK = threading.Lock()


def capture_prerequisite_problem(system: str | None = None, which=shutil.which) -> str | None:
    """Why packet capture cannot work on this computer, or None.

    On Linux and macOS Scapy hands its capture filter ("tcp or udp") to tcpdump to compile. Without
    it the sniffer starts and then sees nothing, which looks like a quiet network, so the sensor
    refuses to start instead. Windows needs Npcap, which is checked separately.
    """
    if (system or platform.system()) == "Windows":
        return None
    if which("tcpdump") is None:
        return (
            "Packet capture is unavailable: tcpdump (libpcap) is not installed. Install it "
            "(for example `apt install tcpdump`), and run the sensor as root or with the "
            "CAP_NET_RAW capability."
        )
    return None


def get_or_create_sensor_id() -> str:
    """Keep a local, stable identifier for this sensor installation."""
    runtime_dir = Path(__file__).resolve().parent / "runtime"
    id_path = runtime_dir / "sensor-id"
    try:
        value = id_path.read_text(encoding="ascii").strip()
        return str(UUID(value))
    except (OSError, ValueError):
        runtime_dir.mkdir(parents=True, exist_ok=True)
        value = str(uuid4())
        id_path.write_text(value, encoding="ascii")
        return value


def _open_windows_secret(path: Path, *, create: bool = False, harden: bool = False):
    """Open a regular local file with a verified, protected DACL on the same handle.

    Existing credentials may need their downloaded ACL replaced before reading. Existing
    signing keys must already be private. New files receive the protected security descriptor
    at creation, before any sensitive bytes can be written.
    """
    import ctypes as c
    import msvcrt
    from ctypes import wintypes as w

    kernel = c.WinDLL("kernel32", use_last_error=True)
    security = c.WinDLL("advapi32", use_last_error=True)
    P = c.c_void_p
    D = w.DWORD
    H = w.HANDLE
    B = w.BOOL

    def api(dll, name, result, *args):
        fn = getattr(dll, name)
        fn.restype = result
        fn.argtypes = args
        return fn

    close = api(kernel, "CloseHandle", B, H)
    free = api(kernel, "LocalFree", P, P)
    get_current_process = api(kernel, "GetCurrentProcess", H)
    open_token = api(security, "OpenProcessToken", B, H, D, c.POINTER(H))
    token_info = api(security, "GetTokenInformation", B, H, D, P, D, c.POINTER(D))
    sid_text = api(security, "ConvertSidToStringSidW", B, P, c.POINTER(P))
    get_security = api(
        security, "GetSecurityInfo", D, H, D, D,
        c.POINTER(P), c.POINTER(P), c.POINTER(P), c.POINTER(P), c.POINTER(P),
    )
    control_info = api(
        security, "GetSecurityDescriptorControl", B, P, c.POINTER(w.WORD), c.POINTER(D)
    )
    get_ace = api(security, "GetAce", B, P, D, c.POINTER(P))
    descriptor_from_text = api(
        security, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        B, w.LPCWSTR, D, c.POINTER(P), c.POINTER(D),
    )
    descriptor_dacl = api(
        security, "GetSecurityDescriptorDacl", B, P, c.POINTER(B), c.POINTER(P), c.POINTER(B)
    )
    set_security = api(security, "SetSecurityInfo", D, H, D, D, P, P, P, P)

    class SecurityAttributes(c.Structure):
        _fields_ = [("nLength", D), ("lpSecurityDescriptor", P), ("bInheritHandle", B)]

    class FileInfo(c.Structure):
        _fields_ = [
            ("attributes", D), ("created", w.FILETIME), ("accessed", w.FILETIME),
            ("written", w.FILETIME), ("volume", D), ("size_high", D), ("size_low", D),
            ("links", D), ("index_high", D), ("index_low", D),
        ]

    class Acl(c.Structure):
        _fields_ = [
            ("revision", c.c_ubyte), ("reserved", c.c_ubyte), ("size", w.WORD),
            ("count", w.WORD), ("reserved2", w.WORD),
        ]

    class AceHeader(c.Structure):
        _fields_ = [("type", c.c_ubyte), ("flags", c.c_ubyte), ("size", w.WORD)]

    create_file = api(
        kernel, "CreateFileW", H, w.LPCWSTR, D, D, c.POINTER(SecurityAttributes), D, D, H,
    )
    get_file_info = api(kernel, "GetFileInformationByHandle", B, H, c.POINTER(FileInfo))

    def sid_string(sid):
        out = P()
        if not sid or not sid_text(sid, c.byref(out)):
            raise PermissionError("Cannot verify file identity")
        try:
            return c.wstring_at(out.value)
        finally:
            free(out)

    token = H()
    if not open_token(get_current_process(), 0x0008, c.byref(token)):  # TOKEN_QUERY
        raise c.WinError(c.get_last_error())
    try:
        size = D()
        token_info(token, 1, None, 0, c.byref(size))  # TokenUser size query
        if not size.value:
            raise c.WinError(c.get_last_error())
        buf = c.create_string_buffer(size.value)
        if not token_info(token, 1, buf, size, c.byref(size)):
            raise c.WinError(c.get_last_error())
        current_sid = sid_string(c.cast(buf, c.POINTER(P))[0])
    finally:
        close(token)

    system_sid = "S-1-5-18"
    trusted = {current_sid, system_sid}
    # Elevated processes can create files owned by the Administrators group, which is
    # privileged anyway. Do not trust an unrelated local user's ownership.
    owner_sids = trusted | {"S-1-5-32-544"}
    sd = P()
    attributes = None
    if create or harden:
        dacl_text = "".join(f"(A;;FA;;;{sid})" for sid in sorted(trusted))
        if not descriptor_from_text(f"O:{current_sid}D:P{dacl_text}", 1, c.byref(sd), None):
            raise c.WinError(c.get_last_error())
        attributes = SecurityAttributes(c.sizeof(SecurityAttributes), sd, False)

    def verify(handle, *, acl=True):
        info = FileInfo()
        if not get_file_info(handle, c.byref(info)):
            raise c.WinError(c.get_last_error())
        # Reject directories, reparse points and hard links on this very handle.
        if info.attributes & (0x10 | 0x400) or info.links != 1:
            raise PermissionError("Secret file must be a single regular file")
        owner, dacl, existing = P(), P(), P()
        result = get_security(
            handle, 1, 0x1 | 0x4, c.byref(owner), None, c.byref(dacl), None,
            c.byref(existing),
        )
        if result:
            raise c.WinError(result)
        try:
            if sid_string(owner) not in owner_sids:
                raise PermissionError("Secret file has an untrusted owner")
            if not acl:
                return
            control, revision = w.WORD(), D()
            if not control_info(existing, c.byref(control), c.byref(revision)):
                raise c.WinError(c.get_last_error())
            if not dacl or not control.value & 0x1000:  # SE_DACL_PROTECTED
                raise PermissionError("Secret file DACL is not protected")
            for i in range(c.cast(dacl, c.POINTER(Acl)).contents.count):
                ace = P()
                if not get_ace(dacl, i, c.byref(ace)):
                    raise c.WinError(c.get_last_error())
                header = c.cast(ace, c.POINTER(AceHeader)).contents
                # Only plain, explicit ACCESS_ALLOWED_ACE entries for trusted SIDs.
                if header.type != 0 or header.flags & 0x10 or header.size < 12:
                    raise PermissionError("Secret file has unsupported permissions")
                if sid_string(ace.value + 8) not in trusted:
                    raise PermissionError("Secret file grants access to another identity")
        finally:
            free(existing)

    handle = None
    try:
        access = (0x40000000 if create else 0x80000000) | 0x20000  # READ_CONTROL
        if harden and not create:
            access |= 0x40000  # WRITE_DAC
        handle = create_file(
            str(path), access, 0, c.byref(attributes) if create else None,
            1 if create else 3, 0x80 | 0x00200000, None,  # OPEN_REPARSE_POINT
        )
        if handle == c.c_void_p(-1).value:
            handle = None
            raise c.WinError(c.get_last_error())
        if harden and not create:
            verify(handle, acl=False)
            present, defaulted, dacl = B(), B(), P()
            if not descriptor_dacl(sd, c.byref(present), c.byref(dacl), c.byref(defaulted)) or not present.value or not dacl:
                raise PermissionError("Cannot prepare protected file permissions")
            # Replace the entire DACL, not merely inherited entries or grants for one identity.
            result = set_security(handle, 1, 0x4 | 0x80000000, None, None, dacl, None)
            if result:
                raise c.WinError(result)
        verify(handle)
        fd = msvcrt.open_osfhandle(handle, os.O_BINARY | (os.O_WRONLY if create else os.O_RDONLY))
        handle = None  # the descriptor now owns the Windows handle
        try:
            return os.fdopen(fd, "wb" if create else "rb")
        except BaseException:
            os.close(fd)
            raise
    finally:
        if handle is not None:
            close(handle)
        if sd:
            free(sd)


def _open_secret(path: Path, *, create: bool = False, harden_windows: bool = False):
    if os.name == "nt":
        return _open_windows_secret(path, create=create, harden=harden_windows)
    return _open_posix_secret(path, create=create)


def _open_posix_secret(path: Path, *, create: bool = False):
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL if create else os.O_RDONLY)
    flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or info.st_mode & 0o077
        ):
            raise PermissionError("Secret file must be private, regular and owned by the sensor user")
        return os.fdopen(fd, "wb" if create else "rb")
    except BaseException:
        os.close(fd)
        raise


def _publish_private_key(path: Path, pem: bytes) -> None:
    """Write only to a protected temporary file, then atomically publish without overwrite."""
    temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    stream = _open_secret(temporary, create=True)
    try:
        with stream:
            stream.write(pem)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "nt":
            # On Windows rename refuses an existing destination.
            temporary.rename(path)
        else:
            # POSIX rename overwrites; link instead to preserve concurrently created keys.
            os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def get_or_create_sensor_key() -> tuple[Ed25519PrivateKey, str]:
    """Persist a per-installation Ed25519 key and return its base64 raw public key."""
    runtime_dir = Path(__file__).resolve().parent / "runtime"
    key_path = runtime_dir / "sensor-signing-key.pem"
    runtime_dir.mkdir(parents=True, exist_ok=True)

    def load():
        with _open_secret(key_path) as stream:
            private = serialization.load_pem_private_key(stream.read(), password=None)
        if not isinstance(private, Ed25519PrivateKey):
            raise RuntimeError("Stored sensor signing key has an unsupported format.")
        return private

    try:
        try:
            private_key = load()
        except FileNotFoundError:
            candidate = Ed25519PrivateKey.generate()
            pem = candidate.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            try:
                _publish_private_key(key_path, pem)
            except FileExistsError:
                # Another starting sensor won; never overwrite its identity.
                pass
            private_key = load()
    except OSError as exc:
        raise RuntimeError("Cannot read or create sensor signing key with secure file permissions.") from exc
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private_key, base64.b64encode(public_key).decode("ascii")


def next_sensor_request_counter() -> int:
    """Persist a strictly increasing request counter to prevent signed-request replay."""
    runtime_dir = Path(__file__).resolve().parent / "runtime"
    counter_path = runtime_dir / "sensor-request-counter"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    with _COUNTER_LOCK:
        try:
            previous = int(counter_path.read_text(encoding="ascii").strip())
        except FileNotFoundError:
            previous = 0
        except ValueError as exc:
            raise RuntimeError("Sensor request counter is damaged; rotate the sensor credential to re-enroll.") from exc
        current = previous + 1
        temporary = counter_path.with_suffix(".tmp")
        temporary.write_text(str(current), encoding="ascii")
        temporary.replace(counter_path)
        return current


def credentials_from_file(path: Path) -> tuple[str, str]:
    """Read panel credentials only after verifying secure file permissions."""
    try:
        with _open_secret(path.expanduser(), harden_windows=True) as stream:
            data = json.loads(stream.read().decode("utf-8-sig"))
    except OSError as exc:
        raise RuntimeError(f"cannot read {path.name}: secure file permissions required") from exc
    except ValueError as exc:
        raise RuntimeError(f"{path.name} is not valid JSON") from exc
    email = data.get("email") if isinstance(data, dict) else None
    password = data.get("password") if isinstance(data, dict) else None
    if not isinstance(email, str) or "@" not in email or not isinstance(password, str) or not password:
        raise RuntimeError(f"{path.name} must contain an email and a password")
    return email.strip(), password


class CaptureEnded(RuntimeError):
    """The job ended but the device can start a fresh session."""


class SensorAuthorizationError(RuntimeError):
    """The server rejected a sensor credential or live-session authorization."""


def apply_delivery(args, policy, revision=None, sensor_id=None):
    if not isinstance(policy, dict):
        return
    if sensor_id is not None and policy.get("sensor_id") != str(sensor_id):
        return
    size, delay = policy.get("batch_size"), policy.get("flush_seconds")
    if type(size) is int and type(delay) is int and 1 <= size <= 100 and 1 <= delay <= 60:
        args.batch_size, args.flush_seconds = size, delay
        if isinstance(revision, str):
            try:
                revision = str(UUID(revision))
            except ValueError:
                return
            return {"revision": revision, "batch_size": size, "flush_seconds": delay}


def peak_memory_bytes() -> int | None:
    """Process lifetime high-water mark, normalized to bytes."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("remaining", ctypes.c_size_t * 7),
            ]

        current = ctypes.WinDLL("kernel32").GetCurrentProcess
        current.restype = wintypes.HANDLE
        read = ctypes.WinDLL("psapi").GetProcessMemoryInfo
        read.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        info = Counters()
        info.cb = ctypes.sizeof(info)
        if read(current(), ctypes.byref(info), info.cb):
            return info.PeakWorkingSetSize
        return None
    if sys.platform.startswith("linux") or sys.platform == "darwin":
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak if sys.platform == "darwin" else peak * 1024
    return None


class UploadBudget:
    """Pace event bodies before signing. Reserve headroom for control traffic."""

    def __init__(self):
        self.last = time.monotonic()
        self.cpu = time.process_time()

    def wait(self, size: int) -> None:
        # No credit from idle periods. Sleep against the larger debt, never spin.
        now = time.monotonic()
        cpu = time.process_time()
        elapsed = now - self.last
        network = size / (112 << 10)
        # Bound the delay caused by unrelated capture threads after a long pause.
        cpu_debt = min(1.0, (cpu - self.cpu) / 0.20 - elapsed)
        delay = max(network, cpu_debt)
        if delay > 0:
            time.sleep(delay)
        self.last = time.monotonic()
        self.cpu = time.process_time()


class ResourceWindow:
    """Per-window soft limits. Network counts outbound JSON bodies, excluding TLS."""
    def __init__(self):
        self.started = time.monotonic()
        self.cpu = time.process_time()
        self.network = self.batches = self.events = self.retries = 0

    def record(self, size, count, retry=False):
        self.network += size
        self.batches += int(count > 0)
        self.events += count
        self.retries += int(retry)

    def report(self, spool, peak_bytes):
        elapsed = max(time.monotonic() - self.started, 0.001)
        values = {
            "cpu_percent": round(100 * (time.process_time() - self.cpu) / elapsed, 2),
            "peak_bytes": peak_bytes,
            "disk_bytes": sum(f.stat().st_size for f in spool.glob("*") if f.is_file()),
            "bytes_per_second": round(self.network / elapsed, 2),
        }
        limits = dict(cpu_percent=25, peak_bytes=256 << 20, disk_bytes=100 << 20,
                      bytes_per_second=128 << 10)
        return dict(values, exceeded=[k for k in values if values[k] is not None and values[k] > limits[k]],
                    batches=self.batches, events=self.events, retries=self.retries)


class ApiClient:
    def __init__(
        self,
        base_url: str,
        email: str,
        password: str,
        sensor_id: str,
        verify: str | bool = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.sensor_id = sensor_id
        self.private_key, self.public_key = get_or_create_sensor_key()
        # `verify` is True (the system's trusted authorities) or the path of
        # the one certificate this sensor accepts for its server.
        self.session = httpx.Client(timeout=10.0, follow_redirects=False, verify=verify)
        # Kept in memory for the life of the process so the sensor can sign in
        # again when its session cannot be refreshed (see _renew_access).
        self._email, self._password = email, password
        response = self._login()
        if response.is_error:
            raise RuntimeError(f"API login failed ({response.status_code}): {safe_message(response)}")
        self.access_token = response.json()["access_token"]

    def _login(self) -> httpx.Response:
        return self.session.post(
            f"{self.base_url}/api/v1/auth/login",
            json={"email": self._email, "password": self._password},
        )

    def _renew_access(self) -> None:
        """Get a new access token after a 401, by refresh or by signing in again.

        Refresh relies on a cookie that a production server marks Secure, and an
        HTTP client does not return such a cookie over plain http:// (the local
        sensor talks to http://127.0.0.1). Signing in again covers that case.
        A revoked or disabled sensor account fails both and stops the sensor.
        """
        refresh = self.session.post(f"{self.base_url}/api/v1/auth/refresh")
        if refresh.is_success:
            self.access_token = refresh.json()["access_token"]
            return
        if refresh.status_code not in (401, 403):
            raise RuntimeError(f"Session refresh failed ({refresh.status_code})")
        login = self._login()
        if login.status_code in (401, 403):
            raise SensorAuthorizationError("Sensor credentials are no longer authorized.")
        if login.is_error:
            raise RuntimeError(f"Sign-in after an expired session failed ({login.status_code})")
        self.access_token = login.json()["access_token"]

    def _before_send(self, size: int, count: int, retry: bool) -> None:
        if count:
            if not hasattr(self, "budget"):
                self.budget = UploadBudget()
            self.budget.wait(size)
        if hasattr(self, "usage"):
            self.usage.record(size, count, retry)

    def post(self, path: str, payload: dict) -> dict:
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
        count = len(payload.get("events", []))
        self._before_send(len(body), count, getattr(self, "replaying", False))
        headers = {"Authorization": f"Bearer {self.access_token}", "Content-Type": "application/json"}
        if path.startswith("/api/v1/ingest/live/"):
            headers.update(self._sensor_proof(path, body))
        response = self.session.post(
            f"{self.base_url}{path}",
            content=body,
            headers=headers,
        )
        if response.status_code == 401:
            self._renew_access()
            self._before_send(len(body), count, True)
            headers["Authorization"] = f"Bearer {self.access_token}"
            if path.startswith("/api/v1/ingest/live/"):
                headers.update(self._sensor_proof(path, body))
            response = self.session.post(
                f"{self.base_url}{path}",
                content=body,
                headers=headers,
            )
        if response.status_code == 409 and path.startswith("/api/v1/ingest/live/"):
            try:
                code = response.json().get("error", {}).get("code")
            except (ValueError, AttributeError):
                code = None
            if code == "capture_not_running":
                raise CaptureEnded("Capture session ended. Restart with a new job.")
            if code == "sensor_session_already_running" and path == "/api/v1/ingest/live/start":
                raise SensorAuthorizationError(
                    f"New sensor session start blocked (409): {safe_message(response)}"
                )
        if response.status_code in (401, 403, 409):
            raise SensorAuthorizationError(
                f"Sensor access is no longer authorized ({response.status_code}): {safe_message(response)}"
            )
        if response.is_error:
            raise RuntimeError(f"API request failed ({response.status_code}): {safe_message(response)}")
        if path.startswith("/api/v1/ingest/live/") and path.endswith("/events"):
            # A response is not a delivery ACK unless every input event is accounted for.
            # Keep the original batch for retry, including across sessions, if ambiguous.
            try:
                acknowledgement = response.json()
            except ValueError:
                raise RuntimeError("Invalid live event acknowledgement") from None
            if not response.is_success or not isinstance(acknowledgement, dict):
                raise RuntimeError("Invalid live event acknowledgement")
            counts = [acknowledgement.get(key) for key in ("accepted", "duplicates", "quarantined")]
            if any(type(value) is not int or value < 0 for value in counts) or sum(counts) != count:
                raise RuntimeError("Incomplete live event acknowledgement")
            return acknowledgement
        return response.json()

    def _sensor_proof(self, path: str, body: bytes) -> dict[str, str]:
        timestamp = str(int(time.time()))
        counter = str(next_sensor_request_counter())
        message = f"{self.sensor_id}\n{counter}\n{timestamp}\nPOST\n{path}\n".encode() + body
        signature = self.private_key.sign(message)
        return {
            "X-Sentinel-Sensor-ID": self.sensor_id,
            "X-Sentinel-Counter": counter,
            "X-Sentinel-Timestamp": timestamp,
            "X-Sentinel-Signature": base64.b64encode(signature).decode("ascii"),
        }

    def get(self, path: str) -> Any:
        response = self.session.get(
            f"{self.base_url}{path}",
            headers={"Authorization": f"Bearer {self.access_token}"},
        )
        if response.status_code in (401, 403, 409):
            raise SensorAuthorizationError(
                f"Sensor access is no longer authorized ({response.status_code}): {safe_message(response)}"
            )
        if response.is_error:
            raise RuntimeError(f"API request failed ({response.status_code}): {safe_message(response)}")
        return response.json()


def safe_message(response: httpx.Response) -> str:
    try:
        body = response.json()
        return str(body.get("error", {}).get("message", "Request rejected"))[:300]
    except (ValueError, AttributeError):
        return "Request rejected"


def list_interfaces_data() -> list[dict]:
    items = []
    for name in get_if_list():
        iface = conf.ifaces.get(name)
        display_name = getattr(iface, "name", None) or "Unknown adapter"
        description = getattr(iface, "description", None) or ""
        try:
            addresses = sorted(
                {
                    address
                    for values in getattr(iface, "ips", {}).values()
                    for address in values
                    if address not in {"0.0.0.0", "::"}
                }
            )
        except (AttributeError, TypeError):  # Some Npcap pseudo-interfaces have no address map.
            addresses = []
        items.append(
            {
                "capture_interface": name,
                "display_name": display_name,
                "description": description,
                "addresses": addresses,
            }
        )
    return items


def list_interfaces() -> None:
    for item in list_interfaces_data():
        name = item["capture_interface"]
        display_name = item["display_name"]
        description = item["description"]
        addresses = item["addresses"]
        print(f"Adapter: {display_name}")
        if description and description != display_name:
            print(f"  Description: {description}")
        print(f"  IP address: {', '.join(addresses) if addresses else 'none assigned (inactive or virtual adapter)'}")
        print(f"  Capture interface: {name}")


def project_env_credentials() -> tuple[str, str]:
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.is_file():
        raise RuntimeError(f"Project .env file not found: {env_path}")
    values: dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8-sig").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key.strip()] = value
    email = values.get("SENTINEL_SENSOR_EMAIL", "").strip()
    password = values.get("SENTINEL_SENSOR_PASSWORD", "")
    if not email or not password:
        raise RuntimeError(
            ".env must contain SENTINEL_SENSOR_EMAIL and SENTINEL_SENSOR_PASSWORD for a dedicated "
            "ingestion_service account. Do not use the administrator account for a sensor."
        )
    return email, password


# The spool holds event batches the server could not take. It is bounded so a long outage cannot
# fill the disk: when a limit is reached the oldest batches are dropped first (the newest events
# are the most useful) and the drop is reported on the console.
SPOOL_MAX_AGE_SECONDS = 7 * 86400
SPOOL_MAX_FILES = 2000
SPOOL_MAX_BYTES = 500 * 1024 * 1024
QUARANTINE_MAX_FILES = 20
STALE_TEMP_SECONDS = 3600


class _WaitingToRetry(RuntimeError):
    """Raised instead of calling a server that failed moments ago."""


class Backoff:
    """Exponential wait with jitter, so a recovering server is not hit by every sensor at once."""

    def __init__(self, base: float = 10.0, cap: float = 300.0, jitter: float = 0.2) -> None:
        self.base = base
        self.cap = cap
        self.jitter = jitter
        self.failures = 0

    def success(self) -> None:
        self.failures = 0

    def failure(self) -> float:
        """Record a failure and return how many seconds to wait before the next attempt."""
        self.failures += 1
        delay = min(self.cap, self.base * (2 ** (self.failures - 1)))
        return delay * (1 + self.jitter * (2 * random.random() - 1))


def _spool_files(spool: Path) -> list[Path]:
    cutoff = time.time() - SPOOL_MAX_AGE_SECONDS
    active = []
    for path in sorted(spool.glob("unsent-*.json")):
        try:
            if path.stat().st_mtime <= cutoff:
                path.unlink()
                print("Expired offline batch removed.", file=sys.stderr)
            else:
                active.append(path)
        except FileNotFoundError:
            continue
    return active


def _enforce_spool_limits(files: list[Path], incoming_bytes: int) -> int:
    """Delete the oldest batches until one more of this size fits. Returns how many were dropped."""
    sizes = {}
    for path in files:
        try:
            sizes[path] = path.stat().st_size
        except OSError:
            sizes[path] = 0
    total = sum(sizes.values()) + incoming_bytes
    dropped = 0
    while files and (len(files) + 1 > SPOOL_MAX_FILES or total > SPOOL_MAX_BYTES):
        oldest = files.pop(0)
        oldest.unlink(missing_ok=True)
        total -= sizes.get(oldest, 0)
        dropped += 1
    if dropped:
        print(
            f"The unsent-event queue reached its limit; dropped the {dropped} oldest batch(es).",
            file=sys.stderr,
        )
    return dropped


_SPOOL_TIME = "%Y%m%dT%H%M%S%fZ"
_spool_write_lock = threading.Lock()


def _next_spool_stamp(files: list[Path]) -> str:
    """Keep lexical replay order even after the system clock moves backwards."""
    now = datetime.now(UTC)
    for path in reversed(files):
        stamp = path.stem.split("-", 2)[1]
        if len(stamp) != 22:
            continue
        try:
            previous = datetime.strptime(stamp, _SPOOL_TIME).replace(tzinfo=UTC)
        except ValueError:
            continue
        if previous >= now:
            now = previous + timedelta(microseconds=1)
        break
    return now.strftime(_SPOOL_TIME)


def spool_events(spool: Path, events: list[dict]) -> Path:
    """Save a batch the server did not take. The file appears complete or not at all."""
    spool.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(events, indent=2)
    data = payload.encode("utf-8")
    if len(data) > SPOOL_MAX_BYTES:
        raise ValueError("Batch exceeds spool capacity")
    with _spool_write_lock:
        files = _spool_files(spool)
        stamp = _next_spool_stamp(files)
        name = f"unsent-{stamp}-{time.perf_counter_ns():020d}-{uuid4().hex[:6]}.json"
        path = spool / name
        temporary = spool / f".tmp-{uuid4().hex}"
        try:
            with temporary.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)  # atomic: no half-written active batch
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass  # the stale-temporary cleanup will retry
        # Do not evict recoverable records until their replacement is on disk.
        # This can briefly use space for one additional batch.
        _enforce_spool_limits(files, len(data))
        return path


def _quarantine(path: Path) -> Path | None:
    """Move a batch that cannot be read aside so it never blocks the ones behind it."""
    target = path.with_name("bad-" + path.name)
    try:
        os.replace(path, target)
    except OSError:
        return None
    bad = sorted(path.parent.glob("bad-*.json"))
    for old in bad[: max(0, len(bad) - QUARANTINE_MAX_FILES)]:
        try:
            old.unlink()
        except OSError:
            pass
    return target


def _remove_stale_temporaries(spool: Path) -> None:
    now = time.time()
    for path in spool.glob(".tmp-*"):
        try:
            if now - path.stat().st_mtime > STALE_TEMP_SECONDS:
                path.unlink()
        except OSError:
            pass


def _require_batch_size(size: int) -> None:
    # Match the CLI and policy limits before consuming pending data or touching a file.
    if type(size) is not int or not 1 <= size <= 100:
        raise ValueError("Batch size must be an integer between 1 and 100")


def persist_pending(spool: Path, batch: list[dict], pending: queue.SimpleQueue, size: int) -> None:
    """Drain in order after capture has stopped and the current job has closed."""
    _require_batch_size(size)
    while batch or not pending.empty():
        while len(batch) < size and not pending.empty():
            batch.append(pending.get())
        spool_events(spool, batch)
        batch.clear()


def replay_spool(
    api: ApiClient, job_id: str, spool: Path, batch_size: int, *, max_seconds: float | None = None
) -> int:
    """Forward saved batches to the current live session; retain a file until all posts succeed.

    A file that is not a valid batch is set aside as `bad-*` and the next one is tried; a failed
    upload stops the pass (the server is not reachable, so the rest would fail too).
    """
    _require_batch_size(batch_size)
    deadline = None if max_seconds is None else time.monotonic() + max_seconds
    recovered = 0
    if spool.exists():
        _remove_stale_temporaries(spool)
    for path in _spool_files(spool):
        if recovered and deadline is not None and time.monotonic() >= deadline:
            break
        try:
            events = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(events, list) or not all(isinstance(event, dict) for event in events):
                raise ValueError("spool file must contain a list of event objects")
        except OSError:
            # A transient read failure says nothing about the contents. Retry in order.
            print(f"Cannot read queued batch {path.name}; retrying on the next pass.", file=sys.stderr)
            break
        except ValueError as exc:
            moved = _quarantine(path)
            print(
                f"Queued batch {path.name} is unreadable and was set aside"
                f"{' as ' + moved.name if moved else ''}: {exc}",
                file=sys.stderr,
            )
            continue
        try:
            for start in range(0, len(events), batch_size):
                batch = events[start : start + batch_size]
                api.replaying = True
                try:
                    api.post(f"/api/v1/ingest/live/{job_id}/events", {"events": batch})
                finally:
                    api.replaying = False
                recovered += len(batch)
            path.unlink()
        except (SensorAuthorizationError, CaptureEnded):
            raise
        except (OSError, httpx.HTTPError, RuntimeError) as exc:
            print(f"Could not replay queued batch {path.name}; it remains on disk: {exc}", file=sys.stderr)
            break
    if recovered:
        print(f"Replayed {recovered} queued events from an earlier API interruption.")
    return recovered


def _parse_port(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    if isinstance(value, str) and not (value.isascii() and value.isdecimal()):
        return None
    try:
        port = int(value)
    except ValueError:
        return None
    return port if 0 <= port <= 65535 else None


def parse_packet(packet, *, interface: str, host: str, seen: dict, output: queue.SimpleQueue) -> None:
    if IP in packet:
        layer = packet[IP]
        address_type = ipaddress.IPv4Address
    elif IPv6 in packet:
        layer = packet[IPv6]
        address_type = ipaddress.IPv6Address
    else:
        return

    src = getattr(layer, "src", None)
    dst = getattr(layer, "dst", None)
    if not isinstance(src, str) or not isinstance(dst, str):
        return
    try:
        src = str(address_type(src))
        dst = str(address_type(dst))
    except ValueError:
        return

    if TCP in packet:
        tcp = packet[TCP]
        raw_flags = getattr(tcp, "flags", None)
        if isinstance(raw_flags, (float, Decimal, bytes, bytearray)):
            return
        if isinstance(raw_flags, str) and not (raw_flags.isascii() and raw_flags.isdecimal()):
            return
        try:
            flags = int(raw_flags)
        except (TypeError, ValueError, OverflowError):
            return
        if not 0 <= flags <= 0x1FF:
            return
        # An initial SYN may negotiate ECN but cannot carry FIN, RST or ACK.
        if not flags & 0x02 or flags & (0x01 | 0x04 | 0x10):
            return
        protocol, transport = "tcp", tcp
    elif UDP in packet:
        protocol, transport = "udp", packet[UDP]
    else:
        return

    src_port = _parse_port(getattr(transport, "sport", None))
    dst_port = _parse_port(getattr(transport, "dport", None))
    if src_port is None or dst_port is None:
        return

    now = time.monotonic()
    flow = (protocol, src, dst, src_port, dst_port)
    if flow in seen and now - seen[flow] < 15:
        return
    seen[flow] = now
    if len(seen) > 20_000:
        for key, last_seen in list(seen.items()):
            if now - last_seen >= 15:
                seen.pop(key, None)

    timestamp = datetime.now(UTC).isoformat()
    bucket = int(now // 300)
    identity = f"{host}|{interface}|{bucket}|{flow}"
    dedup_key = hashlib.sha256(identity.encode()).hexdigest()
    output.put(
        {
            "event_time": timestamp,
            "event_type": "net.conn",
            "src_ip": src,
            "dst_ip": dst,
            "src_port": src_port,
            "dst_port": dst_port,
            "host_id": host,
            "severity": "informational",
            "protocol": protocol,
            "message": "Observed initial TCP SYN" if protocol == "tcp" else "Observed UDP flow",
            "dedup_key": dedup_key,
            "capture_interface": interface,
            "capture_method": "passive_headers_only",
        }
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Passively observe this Windows host's TCP/UDP flow headers.")
    parser.add_argument("--server", default="http://127.0.0.1:8001", help="SentinelAI API base URL")
    parser.add_argument("--interface", help="Npcap adapter name; use --list-interfaces first")
    parser.add_argument("--list-interfaces", action="store_true", help="List capture adapters and exit")
    parser.add_argument("--source-name", default=f"{platform.node()}-live-sensor", help="Name shown in SentinelAI")
    parser.add_argument("--sensor-id", default=None, help="Stable sensor installation ID; generated if omitted")
    parser.add_argument("--duration-seconds", type=int, default=120, help="Capture duration; 0 runs until Ctrl+C")
    parser.add_argument("--flush-seconds", type=float, default=5.0, help="Upload interval")
    parser.add_argument("--stop-file", help=argparse.SUPPRESS)
    parser.add_argument("--batch-size", type=int, default=25, help="Maximum events per upload batch")
    parser.add_argument(
        "--windows-events",
        action="store_true",
        help="Also collect new Windows Security logon/unlock events (4624/4625/4801)",
    )
    parser.add_argument(
        "--endpoint-events",
        action="store_true",
        help="Also collect selected Windows account/group/service/task/audit events (including 4720/4732/4697/4698/4719/1102)",
    )
    parser.add_argument(
        "--process-events",
        action="store_true",
        help="Also collect new Windows process-creation events (4688); requires Process Creation auditing",
    )
    parser.add_argument(
        "--enforce-blocks",
        action="store_true",
        help=(
            "Allow this computer to apply approved, time-limited IP blocks in Windows Firewall. "
            "Off by default; only over HTTPS or with a server on this same computer"
        ),
    )
    parser.add_argument(
        "--credentials-file",
        help=(
            "JSON file with this sensor's own email and password, as downloaded from the "
            "panel's Add sensor computer form, instead of typing them"
        ),
    )
    parser.add_argument(
        "--ca-file",
        help=(
            "Certificate file (PEM) to trust for an https:// server instead of the system's "
            "authorities, for a server with a private or self-signed certificate"
        ),
    )
    parser.add_argument(
        "--allow-isolation",
        action="store_true",
        help=(
            "Allow this computer to be cut off from the network (except the SentinelAI server) "
            "for a limited time when an isolation is approved. Off by default"
        ),
    )
    parser.add_argument(
        "--allow-account-disable",
        action="store_true",
        help=(
            "Allow approved, time-limited disabling of a local Windows account on this computer. "
            "Off by default"
        ),
    )
    parser.add_argument(
        "--use-project-env",
        action="store_true",
        help="Read the dedicated sensor login from local .env instead of prompting for a password",
    )
    args = parser.parse_args()

    if args.list_interfaces:
        list_interfaces()
        return 0
    if not args.interface:
        parser.error("--interface is required; run --list-interfaces to select an adapter")
    if args.duration_seconds < 0 or args.flush_seconds <= 0 or not 1 <= args.batch_size <= 100:
        parser.error("duration must be >= 0, flush interval > 0, and batch size between 1 and 100")
    problem = capture_prerequisite_problem()
    if problem:
        print(problem, file=sys.stderr)
        return 4
    if conf.L2listen.__class__.__name__ == "_NotAvailableSocket":
        print(
            "Packet capture is unavailable: Scapy cannot find Npcap's wpcap.dll. "
            "Install Npcap, reopen PowerShell as Administrator, and run this sensor again.",
            file=sys.stderr,
        )
        return 4

    windows_log = None
    if args.windows_events or args.process_events or args.endpoint_events:
        try:
            windows_log = WindowsSecurityLog(
                collect_processes=args.process_events,
                collect_endpoint=args.endpoint_events,
            )
            if args.windows_events:
                print("Windows Security collection enabled for new logon/unlock events (4624/4625/4801).")
            if args.process_events:
                print("Windows process-creation collection enabled (4688); executable and parent names only.")
            if args.endpoint_events:
                print("Selected Windows account/group/service/task/security events enabled; allowlisted metadata only.")
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            print(f"Cannot enable Windows Security log collection: {exc}", file=sys.stderr)
            return 4

    tls_verify: str | bool = True
    if args.ca_file:
        ca_path = Path(args.ca_file).expanduser().resolve()
        if not ca_path.is_file():
            print(f"Certificate file not found: {ca_path}", file=sys.stderr)
            return 2
        if not args.server.lower().startswith("https://"):
            print("--ca-file only makes sense with an https:// server address.", file=sys.stderr)
            return 2
        tls_verify = str(ca_path)
    allowed_actions = {
        kind
        for kind, enabled in (
            ("block", args.enforce_blocks),
            ("isolate", args.allow_isolation),
            ("account", args.allow_account_disable),
        )
        if enabled
    }
    if allowed_actions and not server_allows_enforcement(args.server):
        print(
            "Response actions are refused over plain HTTP to another computer: anyone able to "
            "alter that traffic could make this computer block addresses, isolate itself or "
            "disable accounts. Use an https:// server address, or run without the "
            "--enforce-blocks, --allow-isolation and --allow-account-disable options.",
            file=sys.stderr,
        )
        return 2

    def server_reachable() -> bool:
        # Asked right after isolation rules are added; if this fails the
        # isolation is removed again, because nobody could lift it remotely.
        try:
            return httpx.get(
                f"{args.server.rstrip('/')}/api/v1/health", timeout=5.0, verify=tls_verify
            ).is_success
        except httpx.HTTPError:
            return False

    # Always created: actions left by an earlier run must still be lifted when
    # they expire, even if nothing is allowed this time.
    enforcer = BlockEnforcer(
        Path(__file__).resolve().parent / "runtime" / "response-blocks.json",
        args.server,
        allowed=allowed_actions,
        server_reachable=server_reachable,
        notify=show_notice,
    )
    # An isolation must not outlive the sensor that manages it.
    for action_id, state, detail in enforcer.release_isolation("left by an earlier run"):
        print(f"Lifted an isolation from an earlier run ({action_id}): {state} {detail}")
    for action_id, state, detail in enforcer.expire():
        print(f"Lifted an expired action from an earlier run ({action_id}): {state} {detail}")

    if args.use_project_env:
        try:
            email, password = project_env_credentials()
            print(f"Using dedicated sensor credentials for {email} (password hidden).")
        except RuntimeError as exc:
            print(f"Cannot load project credentials: {exc}", file=sys.stderr)
            return 2
    elif args.credentials_file:
        try:
            email, password = credentials_from_file(Path(args.credentials_file))
            print(f"Using sensor credentials for {email} from the credentials file (password hidden).")
        except RuntimeError as exc:
            print(f"Cannot load the credentials file: {exc}", file=sys.stderr)
            return 2
    else:
        email = input("SentinelAI login email: ").strip()
        password = getpass.getpass("SentinelAI login password: ")
    try:
        sensor_id = args.sensor_id or get_or_create_sensor_id()
        api = ApiClient(args.server, email, password, sensor_id, verify=tls_verify)
        capabilities = ["network.headers"]
        if args.windows_events:
            capabilities.append("windows.logon_events")
        if args.process_events:
            capabilities.append("windows.process_events")
        if args.endpoint_events:
            capabilities.append("windows.security_change_events")
        if args.enforce_blocks:
            capabilities.append("response.block_ip")
        if args.allow_isolation:
            capabilities.append("response.isolate_host")
        if args.allow_account_disable:
            capabilities.append("response.disable_account")
        job = api.post(
            "/api/v1/ingest/live/start",
            {
                "source_name": args.source_name,
                "sensor_id": sensor_id,
                "sensor_public_key": api.public_key,
                "host_name": platform.node()[:255],
                "sensor_version": SENSOR_VERSION,
                "capabilities": capabilities,
            },
        )
    except (httpx.HTTPError, RuntimeError, KeyError) as exc:
        print(f"Cannot start sensor session: {exc}", file=sys.stderr)
        return 2

    job_id = str(job["id"])
    host = platform.node()[:255]
    pending: queue.SimpleQueue = queue.SimpleQueue()
    seen: dict = {}
    sniffer = AsyncSniffer(
        iface=args.interface,
        filter="tcp or udp",
        store=False,
        prn=lambda packet: parse_packet(
            packet, interface=args.interface, host=host, seen=seen, output=pending
        ),
    )
    spool = Path(__file__).resolve().parent / "spool"
    api.usage = ResourceWindow()
    try:
        replay_spool(api, job_id, spool, args.batch_size, max_seconds=1.0)
    except CaptureEnded as exc:
        print(exc, file=sys.stderr)
        return 3
    except SensorAuthorizationError as exc:
        print(f"Sensor access was revoked; stopping capture: {exc}", file=sys.stderr)
        return 3
    total_sent = 0
    network_sent = 0
    windows_logons_sent = 0
    process_events_sent = 0
    endpoint_events_sent = 0
    forwarded_event_counts: dict[str, int] = {}
    windows_event_ids_seen: set[int] = set()
    last_event_forwarded_at: str | None = None
    windows_collection_state = "enabled" if windows_log else "disabled"
    windows_event_ids_configured = windows_log.event_ids.copy() if windows_log else []

    def mark_forwarded(events: list[dict]) -> None:
        nonlocal total_sent, network_sent, windows_logons_sent, process_events_sent, endpoint_events_sent, last_event_forwarded_at
        total_sent += len(events)
        network_sent += sum(1 for event in events if event.get("event_type") == "net.conn")
        windows_logons_sent += sum(
            1 for event in events if event.get("event_type") in ("auth.success", "auth.failure")
        )
        process_events_sent += sum(1 for event in events if event.get("event_type") == "process.start")
        endpoint_events_sent += sum(1 for event in events if str(event.get("event_type", "")).startswith("endpoint."))
        for event in events:
            event_type = str(event.get("event_type", "unknown"))[:64]
            forwarded_event_counts[event_type] = forwarded_event_counts.get(event_type, 0) + 1
            event_id = event.get("windows_event_id")
            if isinstance(event_id, int) and 0 < event_id <= 65535:
                windows_event_ids_seen.add(event_id)
        if events:
            last_event_forwarded_at = datetime.now(UTC).isoformat()

    batch: list[dict] = []
    last_flush = time.monotonic()
    last_windows_poll = last_flush
    last_spool_retry = last_flush
    heartbeat_backoff = Backoff(10.0, 120.0)
    applied_policy = None
    next_heartbeat_at = last_flush
    upload_backoff = Backoff(5.0, 120.0)
    upload_blocked_until = 0.0
    authorization_lost = False
    session_ended = False
    deadline = last_flush + args.duration_seconds if args.duration_seconds else None

    try:
        sniffer.start()
        print(f"Passive capture started on {args.interface}. Session {job_id}")
        if windows_log:
            print(
                "Network packets are header-only. Windows collection excludes passwords and "
                "process command lines."
            )
        else:
            print("Only IP/port/protocol/time network headers are collected. Press Ctrl+C to stop.")
        while True:
            now = time.monotonic()
            if now - api.usage.started >= 60:
                try:
                    peak = peak_memory_bytes()
                    print("sensor_usage", json.dumps(api.usage.report(spool, peak)))
                except OSError:
                    print("Usage snapshot unavailable", file=sys.stderr)
                api.usage = ResourceWindow()
            if now >= next_heartbeat_at:
                server_actions = None
                try:
                    heartbeat = api.post(
                        f"/api/v1/ingest/live/{job_id}/heartbeat",
                        {
                            "interface": args.interface[:255],
                            **({"applied_policy": applied_policy} if applied_policy else {}),
                            "events_forwarded": total_sent,
                            "event_counts": dict(list(forwarded_event_counts.items())[:16]),
                            "windows_event_ids_configured": windows_event_ids_configured,
                            "windows_event_ids_seen": sorted(windows_event_ids_seen)[:64],
                            "last_event_forwarded_at": last_event_forwarded_at,
                            "windows_collection_state": windows_collection_state,
                        },
                    )
                    if isinstance(heartbeat, dict):
                        applied_policy = apply_delivery(
                            args, heartbeat.get("delivery_policy"),
                            heartbeat.get("policy_revision"), sensor_id,
                        )
                    if allowed_actions and isinstance(heartbeat, dict):
                        server_actions = heartbeat.get("response_actions")
                    heartbeat_backoff.success()
                    next_heartbeat_at = now + 10.0
                except (SensorAuthorizationError, CaptureEnded):
                    raise
                except (httpx.HTTPError, RuntimeError) as exc:
                    wait = heartbeat_backoff.failure()
                    next_heartbeat_at = now + wait
                    print(f"Sensor heartbeat failed; retrying in {wait:.0f} seconds: {exc}", file=sys.stderr)
                # Expiry runs every time, with or without the server. New
                # blocks are only taken when blocking was allowed at start.
                for action_id, state, detail in enforcer.handle(server_actions):
                    print(f"Response action {action_id}: {state} {detail}".rstrip())
                    try:
                        api.post(
                            f"/api/v1/ingest/live/{job_id}/actions/{action_id}/result",
                            {"result": state, "detail": detail[:200]},
                        )
                    except (SensorAuthorizationError, CaptureEnded):
                        raise
                    except (httpx.HTTPError, RuntimeError) as exc:
                        # The server offers the action again on the next
                        # heartbeat, and the enforcer answers idempotently.
                        print(f"Could not report IP block result; will retry: {exc}", file=sys.stderr)
            if windows_log and now - last_windows_poll >= 5.0:
                try:
                    pending_events = windows_log.poll()
                    for event in pending_events:
                        pending.put(event)
                except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                    print(f"Windows Security log polling failed: {exc}", file=sys.stderr)
                    windows_collection_state = "error"
                    windows_log = None
                last_windows_poll = now
            while not pending.empty() and len(batch) < args.batch_size:
                batch.append(pending.get())
            should_flush = len(batch) >= args.batch_size or (batch and now - last_flush >= args.flush_seconds)
            if should_flush:
                try:
                    if now < upload_blocked_until:
                        raise _WaitingToRetry("waiting before the next upload attempt")
                    api.post(f"/api/v1/ingest/live/{job_id}/events", {"events": batch})
                    mark_forwarded(batch)
                    batch.clear()
                    upload_backoff.success()
                    upload_blocked_until = 0.0
                    replay_spool(api, job_id, spool, args.batch_size, max_seconds=1.0)
                except (SensorAuthorizationError, CaptureEnded):
                    raise
                except _WaitingToRetry:
                    spool_events(spool, batch)
                except (httpx.HTTPError, RuntimeError) as exc:
                    path = spool_events(spool, batch)
                    wait = upload_backoff.failure()
                    upload_blocked_until = now + wait
                    print(f"Upload failed; batch saved to {path}; next attempt in {wait:.0f} seconds: {exc}", file=sys.stderr)
                batch.clear()
                last_flush = now
                print(
                    f"Forwarded {network_sent} network flows and "
                    f"{windows_logons_sent} Windows logon events and "
                    f"{process_events_sent} process-start events and {endpoint_events_sent} endpoint/security events"
                )
            elif spool.exists() and now >= upload_blocked_until and now - last_spool_retry >= args.flush_seconds:
                replay_spool(api, job_id, spool, args.batch_size, max_seconds=1.0)
                last_spool_retry = now
            if deadline and now >= deadline:
                break
            if args.stop_file and Path(args.stop_file).is_file():
                Path(args.stop_file).unlink(missing_ok=True)
                print("Stop requested from SentinelAI; finishing queued events.")
                break
            time.sleep(0.25)
    except CaptureEnded as exc:
        session_ended = True
        print(exc, file=sys.stderr)
        return_code = 3
    except SensorAuthorizationError as exc:
        if not authorization_lost:
            print(f"Sensor access was revoked; stopping capture: {exc}", file=sys.stderr)
        authorization_lost = True
        return_code = 3
    except KeyboardInterrupt:
        print("Stopping captureâ€¦")
    except Exception as exc:
        print(f"Capture stopped: {exc}. Check Npcap, adapter name, and elevated terminal.", file=sys.stderr)
        return_code = 3
    else:
        return_code = 0
    finally:
        try:
            if sniffer.running:
                sniffer.stop()
        except Exception:
            pass
        # A stopped sensor can no longer lift an isolation when it expires, so
        # it is lifted now. IP blocks and disabled accounts keep their end
        # time and are lifted at the next start if it has passed by then.
        try:
            for action_id, state, detail in enforcer.release_isolation("sensor stopped"):
                print(f"Isolation {action_id} lifted because the sensor is stopping: {state}")
                if not authorization_lost and not session_ended:
                    try:
                        api.post(
                            f"/api/v1/ingest/live/{job_id}/actions/{action_id}/result",
                            {"result": state, "detail": detail[:200]},
                        )
                    except Exception:  # noqa: BLE001 - shutting down; the server re-offers it
                        pass
        except Exception as exc:  # noqa: BLE001 - never block shutdown
            print(f"Could not lift isolation while stopping: {exc}", file=sys.stderr)
        if session_ended:
            persist_pending(spool, batch, pending, args.batch_size)
        if authorization_lost:
            while not pending.empty():
                pending.get()
            batch.clear()
        while not pending.empty():
            batch.append(pending.get())
            if len(batch) >= args.batch_size:
                try:
                    api.post(f"/api/v1/ingest/live/{job_id}/events", {"events": batch})
                    mark_forwarded(batch)
                except SensorAuthorizationError as exc:
                    authorization_lost = True
                    print(f"Sensor access was revoked; discarding unsent records: {exc}", file=sys.stderr)
                    batch.clear()
                    break
                except (httpx.HTTPError, RuntimeError) as exc:
                    path = spool_events(spool, batch)
                    print(f"Final upload failed; saved to {path}: {exc}", file=sys.stderr)
                batch.clear()
        if batch:
            try:
                api.post(f"/api/v1/ingest/live/{job_id}/events", {"events": batch})
                mark_forwarded(batch)
            except SensorAuthorizationError as exc:
                authorization_lost = True
                batch.clear()
                print(f"Sensor access was revoked; discarding unsent records: {exc}", file=sys.stderr)
            except (httpx.HTTPError, RuntimeError) as exc:
                path = spool_events(spool, batch)
                print(f"Final upload failed; saved to {path}: {exc}", file=sys.stderr)
        if not authorization_lost and not session_ended:
            try:
                api.post(f"/api/v1/ingest/live/{job_id}/finish", {})
            except (httpx.HTTPError, RuntimeError) as exc:
                print(f"Could not mark the capture session complete: {exc}", file=sys.stderr)

    print(
        f"Capture ended. Forwarded {network_sent} network flows, "
        f"{windows_logons_sent} Windows logon events, {process_events_sent} process-start events, "
        f"and {endpoint_events_sent} endpoint/security events. View the job in Ingestion."
    )
    return locals().get("return_code", 0)


if __name__ == "__main__":
    raise SystemExit(main())
