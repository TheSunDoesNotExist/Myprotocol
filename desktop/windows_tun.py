"""Authenticated local IPC to the elevated, keyless Windows network helper."""

import asyncio
import ctypes
from ctypes import wintypes as W
import json
import os
import pathlib
import secrets
import struct
import sys
import threading
import time

from desktop.profiles import write_private
from diagnostics import event
from vpn import MTU, PacketEndpoint, validate_offer


class VPNSetupError(OSError):
    def __init__(self, reason, stage="vpn_helper"):
        super().__init__(reason)
        self.reason, self.stage = reason, stage


def helper_path():
    if getattr(sys, "frozen", False):
        return pathlib.Path(sys._MEIPASS) / "native/MyownvpnTun.exe"
    return pathlib.Path(__file__).resolve().parents[1] / ".local/tun-helper/MyownvpnTun.exe"


def api():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    signatures = {
        "CreateFileW": ([W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE], W.HANDLE),
        "CreateEventW": ([W.LPVOID, W.BOOL, W.BOOL, W.LPCWSTR], W.HANDLE),
        "CloseHandle": ([W.HANDLE], W.BOOL),
        "ReadFile": ([W.HANDLE, W.LPVOID, W.DWORD, W.LPVOID, W.LPVOID], W.BOOL),
        "WriteFile": ([W.HANDLE, W.LPCVOID, W.DWORD, W.LPVOID, W.LPVOID], W.BOOL),
        "WaitForSingleObject": ([W.HANDLE, W.DWORD], W.DWORD),
        "CancelIoEx": ([W.HANDLE, W.LPVOID], W.BOOL),
        "GetOverlappedResult": ([W.HANDLE, W.LPVOID, W.LPVOID, W.BOOL], W.BOOL),
        "GetNamedPipeServerProcessId": ([W.HANDLE, ctypes.POINTER(W.ULONG)], W.BOOL),
        "GetProcessId": ([W.HANDLE], W.DWORD),
    }
    for name, (args, result) in signatures.items():
        function = getattr(k, name)
        function.argtypes, function.restype = args, result
    return k


class OVERLAPPED(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t),
                ("Offset", W.DWORD), ("OffsetHigh", W.DWORD), ("hEvent", W.HANDLE)]


class SHELLEXECUTEINFO(ctypes.Structure):
    _fields_ = [("cbSize", W.DWORD), ("fMask", W.ULONG), ("hwnd", W.HWND),
        ("lpVerb", W.LPCWSTR), ("lpFile", W.LPCWSTR), ("lpParameters", W.LPCWSTR),
        ("lpDirectory", W.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", W.HINSTANCE),
        ("lpIDList", W.LPVOID), ("lpClass", W.LPCWSTR), ("hkeyClass", W.HKEY),
        ("dwHotKey", W.DWORD), ("hIcon", W.HANDLE), ("hProcess", W.HANDLE)]


class WindowsTun:
    def __init__(self, directory, publish):
        if os.name != "nt":
            raise VPNSetupError("windows_required")
        self.directory, self.publish = pathlib.Path(directory), publish
        self.k = api()
        self.handle = self.process = None
        self.closed = threading.Event()
        self.write_lock = threading.Lock()
        self.reader = None
        self.read_worker = None
        self.restoring = False
        self.statuses = asyncio.Queue(8)
        self.endpoint = PacketEndpoint(self.send_packet, outbound=True)
        self.active = False
        self.prepared = False
        self.ready = asyncio.Event()

    @property
    def marker(self):
        return self.directory / "vpn-locked"

    def notice(self, state):
        event("vpn_network_state", action=state, mode="tun")
        self.publish("network", dict(status=state))

    def launch(self):
        path = helper_path()
        if not path.is_file():
            raise VPNSetupError("helper_missing")
        nonce = secrets.token_hex(16)
        shell = ctypes.WinDLL("shell32", use_last_error=True)
        shell.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFO)]
        shell.ShellExecuteExW.restype = W.BOOL
        info = SHELLEXECUTEINFO()
        info.cbSize, info.fMask = ctypes.sizeof(info), 0x40 | 0x100  # NOCLOSEPROCESS, NOASYNC
        info.lpVerb, info.lpFile = "runas", str(path)
        info.lpParameters = f"--pipe {nonce} --pid {os.getpid()}"
        info.lpDirectory, info.nShow = str(path.parent), 0
        if not shell.ShellExecuteExW(ctypes.byref(info)):
            raise VPNSetupError("administrator_cancelled" if ctypes.get_last_error() == 1223 else "helper_start_failed")
        self.process = info.hProcess
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and not self.closed.is_set():
                handle = self.k.CreateFileW(r"\\.\pipe\MyownvpnTun-" + nonce,
                    0xC0000000, 0, None, 3, 0x40000000, None)  # OVERLAPPED, exclusive client
                if handle != ctypes.c_void_p(-1).value:
                    self.handle = handle
                    pid = W.ULONG()
                    if (not self.k.GetNamedPipeServerProcessId(handle, ctypes.byref(pid))
                            or pid.value != self.k.GetProcessId(self.process)):
                        raise VPNSetupError("helper_identity_failed")
                    return
                if ctypes.get_last_error() not in (2, 231):
                    raise VPNSetupError("helper_pipe_failed")
                if self.k.WaitForSingleObject(self.process, 0) == 0:
                    raise VPNSetupError("helper_busy_or_failed")
                self.closed.wait(.05)
            raise VPNSetupError("helper_timeout")
        except BaseException:
            self.close_pipe()
            raise

    def transfer(self, buffer, length, *, write=False):
        if self.closed.is_set():
            raise VPNSetupError("helper_closed")
        overlapped = OVERLAPPED()
        overlapped.hEvent = self.k.CreateEventW(None, True, False, None)
        if not overlapped.hEvent:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            function = self.k.WriteFile if write else self.k.ReadFile
            result = function(self.handle, buffer, length, None, ctypes.byref(overlapped))
            if not result and ctypes.get_last_error() != 997:
                raise VPNSetupError("helper_disconnected")
            while True:
                status = self.k.WaitForSingleObject(overlapped.hEvent, 5000 if write else 250)
                if status == 0:
                    break
                if not write and status == 258 and not self.closed.is_set():
                    continue
                self.k.CancelIoEx(self.handle, ctypes.byref(overlapped))
                self.k.GetOverlappedResult(self.handle, ctypes.byref(overlapped), ctypes.byref(W.DWORD()), True)
                raise VPNSetupError("helper_io_timeout")
            count = W.DWORD()
            if not self.k.GetOverlappedResult(self.handle, ctypes.byref(overlapped), ctypes.byref(count), False) or count.value == 0:
                raise VPNSetupError("helper_disconnected")
            return count.value
        finally:
            self.k.CloseHandle(overlapped.hEvent)

    def read_exact(self, length):
        result = bytearray()
        while len(result) < length:
            buffer = ctypes.create_string_buffer(length - len(result))
            count = self.transfer(buffer, len(buffer))
            result.extend(buffer.raw[:count])
        return bytes(result)

    def read_frame(self):
        length = struct.unpack("!I", self.read_exact(4))[0]
        if not 2 <= length <= 16385:
            raise VPNSetupError("helper_invalid_message")
        data = self.read_exact(length)
        if data[0] == 2 and len(data) > MTU + 1:
            raise VPNSetupError("helper_invalid_packet")
        return data[0], data[1:]

    def write_frame(self, kind, data):
        if len(data) > 16384:
            raise VPNSetupError("helper_invalid_message")
        data = struct.pack("!I", len(data) + 1) + bytes([kind]) + data
        with self.write_lock:
            while data:
                buffer = ctypes.create_string_buffer(data)
                count = self.transfer(buffer, len(data), write=True)
                data = data[count:]

    async def command(self, action, **fields):
        await asyncio.to_thread(self.write_frame, 1, json.dumps(dict(action=action, **fields), separators=(",", ":")).encode())

    async def read_loop(self):
        try:
            while True:
                self.read_worker = asyncio.create_task(asyncio.to_thread(self.read_frame))
                kind, data = await asyncio.shield(self.read_worker)
                if kind == 2:
                    if not self.active:
                        raise VPNSetupError("helper_unexpected_packet")
                    self.endpoint.feed(data)
                elif kind == 1:
                    value = json.loads(data)
                    if (not isinstance(value, dict) or set(value) != {"stage", "reason"}
                            or not all(isinstance(item, str) and len(item) <= 80 for item in value.values())):
                        raise VPNSetupError("helper_invalid_message")
                    if self.statuses.full():
                        raise VPNSetupError("helper_invalid_message")
                    self.statuses.put_nowait(value)
                else:
                    raise VPNSetupError("helper_invalid_message")
        except (OSError, ValueError) as error:
            if not self.closed.is_set():
                self.endpoint.close()
                if not self.restoring:
                    self.notice("locked" if self.prepared else "unknown")
                raise VPNSetupError("helper_disconnected") from error

    async def expect(self, stage):
        task = asyncio.create_task(self.statuses.get())
        try:
            done, _ = await asyncio.wait((task, self.reader), timeout=55, return_when=asyncio.FIRST_COMPLETED)
            if task in done:
                value = task.result()
            elif not self.statuses.empty():
                value = self.statuses.get_nowait()
            else:
                raise VPNSetupError("helper_disconnected" if self.reader.done() else "helper_timeout", "vpn_" + stage)
            if value["reason"] or value["stage"] != stage:
                raise VPNSetupError(value["reason"] or "helper_state_failed", value["stage"])
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def open(self):
        self.notice("starting")
        await asyncio.to_thread(self.launch)
        self.reader = asyncio.create_task(self.read_loop())
        await self.expect("helper_ready")

    async def prepare(self, profile):
        await self.open()
        # This marker is a UI hint, not an authority for privileged recovery.
        write_private(self.marker, b"1\n")
        await self.command("prepare", server=profile.server, port=profile.port, udp_port=profile.remote_udp)
        await self.expect("protected")
        self.prepared = True
        self.notice("protected")

    async def activate(self, offer):
        offer = validate_offer(offer)
        self.endpoint.configure(offer)
        self.active = True
        await self.command("activate", offer=offer)
        await self.expect("vpn_ready")
        self.ready.set()
        self.notice("active")

    async def send_packet(self, packet):
        await self.ready.wait()
        await asyncio.to_thread(self.write_frame, 2, packet)

    async def restore(self):
        self.restoring = True
        if self.reader is None:
            await self.open()
        await self.command("stop")
        await self.expect("restored")
        self.marker.unlink(missing_ok=True)
        self.notice("restored")

    def close_pipe(self):
        self.closed.set()
        if self.handle:
            self.k.CancelIoEx(self.handle, None)

    async def close(self):
        self.close_pipe()
        if self.reader:
            # Cancellation alone cannot join a worker blocked in a native read.
            # CancelIoEx wakes it; join both layers before closing their HANDLE.
            await asyncio.gather(self.reader, return_exceptions=True)
        if self.read_worker:
            await asyncio.gather(self.read_worker, return_exceptions=True)
        # CancelIoEx has completed the blocked worker before closing its handle.
        if self.handle:
            self.k.CloseHandle(self.handle)
            self.handle = None
        if self.process:
            await asyncio.to_thread(self.k.WaitForSingleObject, self.process, 5000)
            self.k.CloseHandle(self.process)
            self.process = None
        self.endpoint.close()
        self.ready.set()
