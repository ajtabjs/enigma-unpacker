"""Linux process backend: /proc maps, /proc/pid/mem, ptrace, and Wine launching."""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
import signal
import subprocess
import time
from dataclasses import dataclass
from typing import Optional

from .memory import MemoryRegion, ProcessMemory

PTRACE_ATTACH = 16
PTRACE_DETACH = 17

_libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
_libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
_libc.ptrace.restype = ctypes.c_long
_libc.waitpid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.c_int]
_libc.waitpid.restype = ctypes.c_int


@dataclass
class ProcessInfo:
    pid: int
    name: str
    exe: Optional[str]
    cmdline: str = ""

    def to_dict(self) -> dict:
        return {"pid": self.pid, "name": self.name, "exe": self.exe, "cmdline": self.cmdline}


def read_maps(pid: int) -> list[MemoryRegion]:
    regions: list[MemoryRegion] = []
    path = f"/proc/{pid}/maps"
    try:
        handle = open(path, "r", encoding="utf-8", errors="replace")
    except OSError as exc:
        raise FileNotFoundError(f"cannot read {path}: {exc}") from exc

    with handle:
        for line in handle:
            parts = line.rstrip("\n").split(maxsplit=5)
            if len(parts) < 5:
                continue
            address_range, perms, offset_text, _device, inode_text = parts[:5]
            name = parts[5].strip() if len(parts) >= 6 else ""
            try:
                start_text, end_text = address_range.split("-", 1)
                start = int(start_text, 16)
                end = int(end_text, 16)
                offset = int(offset_text, 16)
                inode = int(inode_text, 10)
            except ValueError:
                continue
            regions.append(
                MemoryRegion(
                    start=start,
                    end=end,
                    perms=perms,
                    offset=offset,
                    inode=inode,
                    path=name or None,
                )
            )
    regions.sort(key=lambda region: region.start)
    return regions


def _read_text(path: str, limit: int = 4096) -> str:
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def list_processes() -> list[ProcessInfo]:
    result: list[ProcessInfo] = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        if pid <= 0:
            continue
        comm = _read_text(f"/proc/{pid}/comm").strip() or f"pid-{pid}"
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            exe = None
        raw_cmdline = _read_text(f"/proc/{pid}/cmdline", limit=16384)
        cmdline = " ".join(part for part in raw_cmdline.split("\0") if part)
        result.append(ProcessInfo(pid=pid, name=comm, exe=exe, cmdline=cmdline))
    result.sort(key=lambda info: info.pid)
    return result


class LinuxProcessMemory(ProcessMemory):
    def __init__(self, pid: int, *, attach: bool = False):
        self.pid = pid
        self.regions = read_maps(pid)
        self._fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
        self._attached = False
        self._closed = False

        if attach and pid != os.getpid():
            self._attach()

        if not self._can_read():
            self._attach()
            if not self._can_read():
                self.close()
                raise PermissionError(
                    f"cannot read process {pid} memory; run as root or set kernel.yama.ptrace_scope=0"
                )

    def _can_read(self) -> bool:
        for region in self.regions:
            if not region.readable or region.size <= 0:
                continue
            try:
                data = os.pread(self._fd, 1, region.start)
                return bool(data)
            except OSError as exc:
                if exc.errno in (errno.EIO, errno.ENXIO):
                    continue
                return False
        return False

    def _attach(self) -> None:
        if self._attached or self.pid == os.getpid():
            return
        result = _libc.ptrace(PTRACE_ATTACH, self.pid, None, None)
        if result == -1:
            err = ctypes.get_errno()
            raise PermissionError(
                f"ptrace attach to {self.pid} failed: {os.strerror(err)} "
                "(run as root or set kernel.yama.ptrace_scope=0)"
            )
        status = ctypes.c_int()
        _libc.waitpid(self.pid, ctypes.byref(status), 0)
        self._attached = True

    def _detach(self) -> None:
        if not self._attached:
            return
        _libc.ptrace(PTRACE_DETACH, self.pid, None, None)
        self._attached = False

    def read(self, address: int, size: int) -> bytes:
        if self._closed or size <= 0 or address < 0:
            return b""
        try:
            return os.pread(self._fd, size, address)
        except OSError as exc:
            if exc.errno in (errno.EIO, errno.ENXIO):
                return b""
            if exc.errno in (errno.EACCES, errno.EPERM) and not self._attached:
                try:
                    self._attach()
                    return os.pread(self._fd, size, address)
                except OSError:
                    return b""
            return b""

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            os.close(self._fd)
        except OSError:
            pass
        self._detach()


@dataclass
class LaunchedProcess:
    popen: subprocess.Popen
    command: list[str]
    log_path: str
    target_pid: Optional[int] = None

    def terminate(self) -> None:
        if self.target_pid:
            try:
                os.kill(self.target_pid, signal.SIGTERM)
            except OSError:
                pass
        try:
            os.killpg(os.getpgid(self.popen.pid), signal.SIGTERM)
        except OSError:
            try:
                self.popen.terminate()
            except OSError:
                pass
        try:
            self.popen.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(self.popen.pid), signal.SIGKILL)
            except OSError:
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


def is_pe_file(path: str) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(2) == b"MZ"
    except OSError:
        return False


def launch_target(
    exe: str,
    args: Optional[list[str]] = None,
    *,
    wine: bool = True,
    cwd: Optional[str] = None,
    log_path: str = "target.log",
    env: Optional[dict[str, str]] = None,
) -> LaunchedProcess:
    args = args or []
    command: list[str]
    if wine and is_pe_file(exe):
        command = ["wine", exe, *args]
    else:
        command = [exe, *args]

    environment = dict(os.environ if env is None else env)
    environment.setdefault("WINEDEBUG", "-all")
    handle = open(log_path, "wb")
    popen = subprocess.Popen(
        command,
        cwd=cwd,
        env=environment,
        stdout=handle,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    return LaunchedProcess(popen=popen, command=command, log_path=log_path)


def _descendants(pid: int) -> list[int]:
    result: list[int] = []
    stack = [pid]
    while stack:
        current = stack.pop()
        result.append(current)
        try:
            children_text = _read_text(f"/proc/{current}/task/{current}/children").strip()
        except OSError:
            continue
        for child in children_text.split():
            if child.isdigit():
                stack.append(int(child))
    return result


def _maps_contain(pid: int, target_real: str, target_name: str) -> bool:
    try:
        regions = read_maps(pid)
    except (FileNotFoundError, OSError):
        return False
    for region in regions:
        if not region.path:
            continue
        path = region.path[:-10] if region.path.endswith(" (deleted)") else region.path
        if os.path.basename(path).lower() == target_name:
            return True
        try:
            if os.path.realpath(path) == target_real:
                return True
        except OSError:
            pass
    return False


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
    fallback: Optional[ProcessInfo] = None

    while time.time() < deadline:
        pids = _descendants(launched_pid) if launched_pid else []
        seen = set(pids)
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                pid = int(entry)
                if pid not in seen:
                    pids.append(pid)
                    seen.add(pid)

        for pid in pids:
            if pid == os.getpid():
                continue
            if _maps_contain(pid, target_real, target_name):
                comm = _read_text(f"/proc/{pid}/comm").strip() or f"pid-{pid}"
                try:
                    exe_link = os.readlink(f"/proc/{pid}/exe")
                except OSError:
                    exe_link = None
                return ProcessInfo(pid=pid, name=comm, exe=exe_link, cmdline="")

            if fallback is None:
                try:
                    exe_link = os.readlink(f"/proc/{pid}/exe")
                except OSError:
                    exe_link = None
                if exe_link and os.path.realpath(exe_link) == target_real:
                    comm = _read_text(f"/proc/{pid}/comm").strip() or f"pid-{pid}"
                    fallback = ProcessInfo(pid=pid, name=comm, exe=exe_link, cmdline="")

        if fallback is not None:
            return fallback
        time.sleep(poll)

    return fallback
