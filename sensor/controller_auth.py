"""Windows-local controller identity and operator authorization.

The browser uses HTTP, not ACL-aware named pipes. Never use HTTP headers to
identify its process. Resolve the actual accepted loopback socket to its Windows
owner and require the controller's own user and interactive session. Mutations
also need explicit approval in the elevated controller's desktop dialog. This
avoids sharing a privileged bearer credential with a browser origin.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import socket
import struct
import sys
import threading
from typing import Any

Address = tuple[str, int]
Identity = tuple[str, int]
_MAX_TCP_TABLE = 16 * 1024 * 1024
_ROW = struct.Struct("=IIIIII")
_PROMPT_LOCK = threading.Lock()
_APPROVAL_TIMEOUT = 30.0


def _is_windows() -> bool:
    return sys.platform == "win32"


def _connection_owner(table: bytes, peer: Address, local: Address) -> int | None:
    """Return a unique established IPv4 owner for this exact TCP tuple."""
    if peer[0] != "127.0.0.1" or local[0] != "127.0.0.1" or len(table) < 4:
        return None
    count = struct.unpack_from("=I", table)[0]
    if count > (len(table) - 4) // _ROW.size:
        return None
    loopback = struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0]
    owners = {
        pid
        for i in range(count)
        for state, addr, port, remote, remote_port, pid in (
            _ROW.unpack_from(table, 4 + i * _ROW.size),
        )
        if state == 5  # MIB_TCP_STATE_ESTAB
        and addr == remote == loopback
        and socket.ntohs(port & 0xFFFF) == peer[1]
        and socket.ntohs(remote_port & 0xFFFF) == local[1]
        and pid > 0
    }
    return next(iter(owners)) if len(owners) == 1 else None


def _tcp_client_pid(peer: Address, local: Address) -> int | None:
    """GetExtendedTcpTable(TCP_TABLE_OWNER_PID_CONNECTIONS), IPv4 only."""
    iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)
    get_table = iphlp.GetExtendedTcpTable
    get_table.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
        wintypes.ULONG, ctypes.c_int, wintypes.ULONG,
    ]
    get_table.restype = wintypes.DWORD
    size = wintypes.DWORD(0)
    for _ in range(3):
        status = get_table(None, ctypes.byref(size), False, socket.AF_INET, 4, 0)
        if status != 122 or not 4 <= size.value <= _MAX_TCP_TABLE:
            return None
        buffer = ctypes.create_string_buffer(size.value)
        status = get_table(buffer, ctypes.byref(size), False, socket.AF_INET, 4, 0)
        if status == 122:
            continue  # TCP table changed between size and data queries.
        if status != 0 or size.value > len(buffer):
            return None
        return _connection_owner(buffer.raw[:size.value], peer, local)
    return None


def _windows_process_identity(pid: int) -> Identity | None:
    """Read TokenUser and TokenSessionId using a query-only process handle."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    advapi.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
    ]
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p

    process = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not process:
        return None
    token = wintypes.HANDLE()
    try:
        if not advapi.OpenProcessToken(process, 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
            return None
        required = wintypes.DWORD()
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(required))  # TokenUser
        if not ctypes.sizeof(ctypes.c_void_p) <= required.value <= 65536:
            return None
        user = ctypes.create_string_buffer(required.value)
        if not advapi.GetTokenInformation(
            token, 1, user, len(user), ctypes.byref(required)
        ):
            return None
        sid = ctypes.cast(user, ctypes.POINTER(ctypes.c_void_p))[0]
        sid_text = wintypes.LPWSTR()
        if not sid or not advapi.ConvertSidToStringSidW(sid, ctypes.byref(sid_text)):
            return None
        try:
            account = sid_text.value
            if not account:
                return None
        finally:
            kernel.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
        session = wintypes.DWORD()
        if not advapi.GetTokenInformation(
            token, 12, ctypes.byref(session), ctypes.sizeof(session), ctypes.byref(required)
        ):
            return None
        return account, session.value
    finally:
        if token.value:
            kernel.CloseHandle(token)
        kernel.CloseHandle(process)


def authorize_windows_peer(peer: Address, local: Address) -> bool:
    """Fail closed on missing ownership, different OS identity or session."""
    if not _is_windows() or peer[0] != "127.0.0.1" or local[0] != "127.0.0.1":
        return False
    try:
        pid = _tcp_client_pid(peer, local)
        if pid is None:
            return False
        controller = _windows_process_identity(os.getpid())
        client = _windows_process_identity(pid)
        # Recheck the connection owner after reading identity; deny ambiguity or
        # a connection that closed while its token was being queried.
        return (
            controller is not None and controller[1] != 0
            and client == controller and _tcp_client_pid(peer, local) == pid
        )
    except (OSError, ValueError, AttributeError, ctypes.ArgumentError):
        return False


def describe_command(path: str, payload: dict[str, Any]) -> str | None:
    """Display bounded, escaped values and all requested privileged options."""
    if path == "/capture/start":
        options = (
            "windows_events", "process_events", "endpoint_events", "enforce_blocks",
            "allow_isolation", "allow_account_disable",
        )
        enabled = ", ".join(key for key in options if payload.get(key) is True)
        return (
            f"Start passive sensor on adapter {ascii(str(payload.get('interface', '')))[:140]}.\n"
            f"Enabled optional features: {enabled or 'none'}."
        )
    if path == "/capture/stop":
        return "Stop the passive sensor and finish queued records."
    if path == "/network-scan/start":
        return (
            "Start the bounded network discovery request.\n"
            f"Target: {ascii(str(payload.get('target', '')))[:140]}\n"
            f"Ports: {ascii(payload.get('ports'))[:180]}"
        )
    if path == "/network-scan/stop":
        return "Stop the current network discovery request."
    return None


def _prompt_windows_admin(description: str) -> bool:
    """Show a Windows dialog from the elevated process; errors must deny."""
    try:
        shell = ctypes.WinDLL("shell32", use_last_error=True)
        shell.IsUserAnAdmin.argtypes = []
        shell.IsUserAnAdmin.restype = wintypes.BOOL
        if not shell.IsUserAnAdmin():
            return False
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.MessageBoxW.argtypes = [
            wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT,
        ]
        user32.MessageBoxW.restype = ctypes.c_int
        result = user32.MessageBoxW(
            None,
            f"{description}\n\nApprove only if you just requested this exact action "
            "in SentinelAI. Choose No otherwise.",
            "SentinelAI — Local administrator approval",
            0x00000003 | 0x00000030 | 0x00000100 | 0x00040000,
            # MB_YESNOCANCEL | MB_ICONWARNING | MB_DEFBUTTON2 (No) | MB_TOPMOST
        )
        return result == 6  # IDYES; no/default/error/closed dialog all deny.
    except (OSError, AttributeError, ValueError, ctypes.ArgumentError):
        return False


def approve_windows_command(path: str, payload: dict[str, Any]) -> bool:
    """Local administrator consent in the elevated controller process; never HTTP consent.

    The request expires after a bounded wait even if the interactive desktop is
    unavailable. At most one dialog can remain outstanding; late approvals are
    discarded and further requests deny until that dialog is dismissed.
    """
    description = describe_command(path, payload)
    if not _is_windows() or description is None or not _PROMPT_LOCK.acquire(blocking=False):
        return False
    finished = threading.Event()
    approved = False

    def prompt() -> None:
        nonlocal approved
        try:
            approved = _prompt_windows_admin(description) is True
        except Exception:  # noqa: BLE001 - no UI failure can permit a command
            approved = False
        finally:
            finished.set()
            _PROMPT_LOCK.release()

    try:
        threading.Thread(target=prompt, name="sensor-local-approval", daemon=True).start()
    except (RuntimeError, OSError):
        _PROMPT_LOCK.release()
        return False
    return finished.wait(_APPROVAL_TIMEOUT) and approved
