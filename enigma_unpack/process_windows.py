"""Windows process backend: OpenProcess / VirtualQueryEx / ReadProcessMemory."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import subprocess
import time
from dataclasses import dataclass
from typing import Optional

from .memory import MemoryRegion, ProcessMemory
from .process_linux import ProcessInfo

IS_WINDOWS = os.name == "nt"

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010

MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000

PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80

CREATE_NEW_PROCESS_GROUP = 0x00000200


class MEMORY_BASIC_INFORMATION64(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),
        ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", ctypes.c_ulong),
        ("PartitionId", ctypes.c_ushort),
        ("RegionSize", ctypes.c_ulonglong),
        ("State", ctypes.c_ulong),
        ("Protect", ctypes.c_ulong),
        ("Type", ctypes.c_ulong),
    ]


class MEMORY_BASIC_INFORMATION32(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulong),
        ("AllocationBase", ctypes.c_ulong),
        ("AllocationProtect", ctypes.c_ulong),
        ("RegionSize", ctypes.c_ulong),
        ("State", ctypes.c_ulong),
        ("Protect", ctypes.c_ulong),
        ("Type", ctypes.c_ulong),
    ]


MEMORY_BASIC_INFORMATION = (
    MEMORY_BASIC_INFORMATION64 if ctypes.sizeof(ctypes.c_void_p) == 8 else MEMORY_BASIC_INFORMATION32
)


def _load_libraries():
    if not IS_WINDOWS:
        return None, None, None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    return kernel32, psapi, wintypes


if IS_WINDOWS:
    _kernel32, _psapi, _wt = _load_libraries()
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCVOID,
        ctypes.POINTER(MEMORY_BASIC_INFORMATION),
        ctypes.c_size_t,
    ]
    _kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    _kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCVOID,
        wintypes.LPVOID,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    _kernel32.ReadProcessMemory.restype = wintypes.BOOL
    _kernel32.GetMappedFileNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCVOID,
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    _kernel32.GetMappedFileNameW.restype = wintypes.DWORD
    _kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    _kernel32.QueryDosDeviceW.restype = wintypes.DWORD
    _kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    _psapi.EnumProcesses.argtypes = [
        ctypes.POINTER(wintypes.DWORD),
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _psapi.EnumProcesses.restype = wintypes.BOOL
    _psapi.GetModuleBaseNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.HMODULE,
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    _psapi.GetModuleBaseNameW.restype = wintypes.DWORD
else:
    _kernel32 = _psapi = _wt = None


def _device_map() -> dict[str, str]:
    result: dict[str, str] = {}
    if not IS_WINDOWS:
        return result
    buffer = ctypes.create_unicode_buffer(1024)
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        drive = f"{letter}:"
        if _kernel32.QueryDosDeviceW(drive, buffer, len(buffer)):
            result[buffer.value] = drive
    return result


def _resolve_device_path(path: str, mapping: dict[str, str]) -> str:
    for device, drive in mapping.items():
        if path.lower().startswith(device.lower()):
            return drive + path[len(device):]
    return path


def _process_name(handle) -> str:
    buffer = ctypes.create_unicode_buffer(260)
    if _psapi.GetModuleBaseNameW(handle, None, buffer, len(buffer)):
        return buffer.value
    return ""


def _process_exe(handle) -> Optional[str]:
    buffer = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(len(buffer))
    if _kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
        return buffer.value
    return None


def list_processes() -> list[ProcessInfo]:
    if not IS_WINDOWS:
        raise RuntimeError("Windows backend is only available on Windows")
    count = 4096
    buffer = (wintypes.DWORD * count)()
    needed = wintypes.DWORD()
    if not _psapi.EnumProcesses(buffer, ctypes.sizeof(buffer), ctypes.byref(needed)):
        return []
    result: list[ProcessInfo] = []
    total = needed.value // ctypes.sizeof(wintypes.DWORD)
    for index in range(total):
        pid = int(buffer[index])
        if pid <= 0:
            continue
        handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            continue
        try:
            name = _process_name(handle) or f"pid-{pid}"
            exe = _process_exe(handle)
            result.append(ProcessInfo(pid=pid, name=name, exe=exe, cmdline=""))
        finally:
            _kernel32.CloseHandle(handle)
    result.sort(key=lambda info: info.pid)
    return result


class WindowsProcessMemory(ProcessMemory):
    def __init__(self, pid: int):
        if not IS_WINDOWS:
            raise RuntimeError("Windows backend is only available on Windows")
        self.pid = pid
        self._handle = _kernel32.OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
        )
        if not self._handle:
            error = ctypes.get_last_error()
            raise PermissionError(f"OpenProcess({pid}) failed (Win32 error {error}); try elevated")
        self._device_map = _device_map()
        self.regions = self._read_regions()

    def _read_regions(self) -> list[MemoryRegion]:
        regions: list[MemoryRegion] = []
        address = 0
        size = ctypes.sizeof(MEMORY_BASIC_INFORMATION)
        info = MEMORY_BASIC_INFORMATION()
        name_buffer = ctypes.create_unicode_buffer(1024)

        while True:
            result = _kernel32.VirtualQueryEx(
                self._handle, ctypes.c_void_p(address), ctypes.byref(info), size
            )
            if not result:
                break
            start = int(info.BaseAddress)
            region_size = int(info.RegionSize)
            if region_size <= 0:
                break
            end = start + region_size

            if info.State == MEM_COMMIT:
                readable = info.Protect != 0 and info.Protect != PAGE_NOACCESS and not (info.Protect & PAGE_GUARD)
                writable = info.Protect in (
                    PAGE_READWRITE,
                    PAGE_WRITECOPY,
                    PAGE_EXECUTE_READWRITE,
                    PAGE_EXECUTE_WRITECOPY,
                )
                executable = info.Protect in (
                    PAGE_EXECUTE,
                    PAGE_EXECUTE_READ,
                    PAGE_EXECUTE_READWRITE,
                    PAGE_EXECUTE_WRITECOPY,
                )
                perms = (
                    ("r" if readable else "-")
                    + ("w" if writable else "-")
                    + ("x" if executable else "-")
                    + "p"
                )
                path = None
                if info.Type in (MEM_IMAGE, MEM_MAPPED):
                    name_buffer.value = ""
                    length = _kernel32.GetMappedFileNameW(
                        self._handle, ctypes.c_void_p(start), name_buffer, len(name_buffer)
                    )
                    if length:
                        path = _resolve_device_path(name_buffer.value, self._device_map)
                regions.append(
                    MemoryRegion(
                        start=start,
                        end=end,
                        perms=perms,
                        offset=0,
                        inode=0,
                        path=path,
                    )
                )

            if end <= address:
                break
            address = end

        regions.sort(key=lambda region: region.start)
        return regions

    def read(self, address: int, size: int) -> bytes:
        if not self._handle or size <= 0:
            return b""
        buffer = ctypes.create_string_buffer(size)
        read = ctypes.c_size_t()
        ok = _kernel32.ReadProcessMemory(
            self._handle,
            ctypes.c_void_p(address),
            buffer,
            size,
            ctypes.byref(read),
        )
        if not ok:
            return b""
        return buffer.raw[: read.value]

    def close(self) -> None:
        if self._handle:
            _kernel32.CloseHandle(self._handle)
            self._handle = None


@dataclass
class LaunchedProcess:
    popen: subprocess.Popen
    command: list[str]
    log_path: str
    target_pid: Optional[int] = None

    def terminate(self) -> None:
        if self.target_pid:
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(self.target_pid), "/T", "/F"],
                    capture_output=True,
                    check=False,
                )
            except OSError:
                pass
        try:
            self.popen.terminate()
            self.popen.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            try:
                self.popen.kill()
            except OSError:
                pass

    def log_tail(self, lines: int = 30) -> str:
        try:
            with open(self.log_path, "rb") as handle:
                data = handle.read()
        except OSError:
            return ""
        text = data.decode("utf-8", "replace")
        return "\n".join(text.splitlines()[-lines:])


def launch_target(
    exe: str,
    args: Optional[list[str]] = None,
    *,
    wine: bool = False,
    cwd: Optional[str] = None,
    log_path: str = "target.log",
    env: Optional[dict[str, str]] = None,
) -> LaunchedProcess:
    args = args or []
    environment = dict(os.environ if env is None else env)
    handle = open(log_path, "wb")
    popen = subprocess.Popen(
        [exe, *args],
        cwd=cwd,
        env=environment,
        stdout=handle,
        stderr=subprocess.STDOUT,
        creationflags=CREATE_NEW_PROCESS_GROUP,
    )
    return LaunchedProcess(popen=popen, command=[exe, *args], log_path=log_path)


def find_process_by_exe(
    exe: str,
    *,
    timeout: float = 60.0,
    poll: float = 0.5,
    launched_pid: Optional[int] = None,
) -> Optional[ProcessInfo]:
    target_real = os.path.realpath(exe)
    target_name = os.path.basename(exe).lower()
    deadline = time.time() + timeout

    while time.time() < deadline:
        processes = list_processes()
        for info in processes:
            if info.pid == os.getpid():
                continue
            if info.exe:
                try:
                    if os.path.realpath(info.exe) == target_real:
                        return info
                except OSError:
                    pass
                if os.path.basename(info.exe).lower() == target_name:
                    return info
            if target_name and target_name in info.name.lower():
                return info
        time.sleep(poll)
    return None
