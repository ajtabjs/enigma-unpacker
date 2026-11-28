"""Platform backend selection.

The CLI and GUI only need this module; it picks the `/proc` backend on Linux and
the Win32 backend on Windows while keeping the same call surface.
"""

from __future__ import annotations

import os

if os.name == "nt":
    from .process_windows import (  # noqa: F401
        LaunchedProcess,
        WindowsProcessMemory as ProcessMemoryBackend,
        find_process_by_exe,
        launch_target,
        list_processes,
    )
else:
    from .process_linux import (  # noqa: F401
        LaunchedProcess,
        LinuxProcessMemory as ProcessMemoryBackend,
        find_process_by_exe,
        launch_target,
        list_processes,
    )

__all__ = [
    "LaunchedProcess",
    "ProcessMemoryBackend",
    "find_process_by_exe",
    "launch_target",
    "list_processes",
]
