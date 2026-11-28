"""Command-line front end for the Enigma unpacker."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Optional

from . import __version__
from .backend import (
    ProcessMemoryBackend,
    find_process_by_exe,
    launch_target,
    list_processes,
)
from .dumper import (
    dump_candidate,
    dump_info_text,
    dump_modules,
    dump_region,
    safe_name,
    scan_report_text,
    wait_for_candidate,
)
from .enigma import analyze_candidate, analyze_file
from .memory import best_candidate, scan_pe_candidates
from .pe import PEError, summarize_sections
from .static import static_unpack, static_report_text, write_static_report


def _open_memory(pid: int) -> ProcessMemoryBackend:
    try:
        return ProcessMemoryBackend(pid)
    except FileNotFoundError:
        raise SystemExit(f"error: process {pid} does not exist")
    except PermissionError as exc:
        raise SystemExit(f"error: {exc}")


def _default_out_dir(prefix: str = "dump") -> str:
    return os.path.abspath(f"{prefix}-{time.strftime('%Y%m%d-%H%M%S')}")


def cmd_info(args: argparse.Namespace) -> int:
    path = os.path.abspath(os.path.expanduser(args.file))
    if not os.path.isfile(path):
        raise SystemExit(f"error: no such file: {path}")
    try:
        report = analyze_file(path)
    except (PEError, OSError) as exc:
        raise SystemExit(f"error: {exc}")
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.to_text())
        print()
        print("Sections (layout):")
        print(summarize_sections(report.header))
    return 0


def _scan(pid: int, target: Optional[str], include_system: bool, quick: bool) -> list:
    memory = _open_memory(pid)
    try:
        return scan_pe_candidates(
            memory,
            target_path=target,
            include_system=include_system,
            quick=quick,
        )
    finally:
        memory.close()


def cmd_scan(args: argparse.Namespace) -> int:
    candidates = _scan(args.pid, args.target, args.all, args.quick)
    if args.json:
        print(json.dumps([candidate.to_dict() for candidate in candidates], indent=2))
        return 0
    print(scan_report_text(candidates))
    if args.verbose:
        memory = _open_memory(args.pid)
        try:
            for candidate in candidates[: args.limit]:
                print()
                print(analyze_candidate(memory, candidate))
        finally:
            memory.close()
    return 0 if candidates else 2


def cmd_dump(args: argparse.Namespace) -> int:
    output_dir = args.out or _default_out_dir("enigma-dump")
    memory = _open_memory(args.pid)
    try:
        if args.base:
            candidates = scan_pe_candidates(
                memory,
                target_path=args.target,
                include_system=True,
                quick=True,
            )
            selected = [c for c in candidates if c.base == args.base]
            if not selected:
                # The caller may name a base that the scanner rejected; parse directly.
                from .pe import PEHeader, parse_pe

                header = parse_pe(memory.read(args.base, 0x10000), from_memory=True)
                from .memory import Candidate

                region = memory.region_for(args.base, 1)
                from .memory import MemoryRegion

                selected = [
                    Candidate(
                        base=args.base,
                        header=header,
                        region=region or MemoryRegion(args.base, args.base + 0x1000, "rwxp"),
                        path=region.path if region else None,
                    )
                ]
        else:
            candidates = scan_pe_candidates(
                memory,
                target_path=args.target,
                include_system=False,
                quick=True,
            )
            if not candidates:
                print("error: no PE candidate found in process memory", file=sys.stderr)
                return 2
            selected = candidates[: args.all_candidates] if args.all_candidates else [best_candidate(candidates)]

        results = []
        static_reports = []
        name = None
        if args.target:
            name = safe_name(os.path.splitext(os.path.basename(args.target))[0]) + "_unpacked"
        for candidate in selected:
            assert candidate is not None
            result = dump_candidate(
                memory,
                candidate,
                output_dir,
                name=name,
                zero_enigma=args.zero_enigma,
                restore_entry=args.entry,
                write_raw=not args.no_raw,
                write_sections=args.sections,
            )
            results.append(result)
            print(dump_info_text(candidate, result))
            if args.static and result.valid:
                static_report = static_unpack(result.output_path)
                write_static_report(static_report)
                static_reports.append(static_report)
                print(static_report_text(static_report))
            print()

        if args.json:
            payload = [result.to_dict() for result in results]
            if static_reports:
                payload = {"dumps": payload, "static": [item.to_dict() for item in static_reports]}
            print(json.dumps(payload, indent=2))
        print(f"wrote {len(results)} image(s) to {output_dir}")
        return 0 if all(result.valid for result in results) else 1
    finally:
        memory.close()


def cmd_modules(args: argparse.Namespace) -> int:
    output_dir = args.out or _default_out_dir("enigma-modules")
    memory = _open_memory(args.pid)
    try:
        report = dump_modules(
            memory,
            output_dir,
            include_anonymous=args.anonymous,
            path_filter=args.filter,
        )
    finally:
        memory.close()
    print(f"wrote {len(report)} module mapping(s) to {output_dir}")
    for entry in report[: args.limit]:
        print(
            f"0x{entry['start']:08x}  0x{entry['size']:08x}  "
            f"{os.path.basename(entry['file'])}  {entry['path']}"
        )
    return 0


def cmd_memdump(args: argparse.Namespace) -> int:
    memory = _open_memory(args.pid)
    try:
        written = dump_region(memory, args.base, args.size, args.out)
    finally:
        memory.close()
    print(f"wrote {written} bytes to {args.out}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    exe = os.path.abspath(os.path.expanduser(args.exe))
    if not os.path.isfile(exe):
        raise SystemExit(f"error: no such file: {exe}")
    output_dir = args.out or _default_out_dir("enigma-dump")

    os.makedirs(output_dir, exist_ok=True)
    log_path = os.path.join(output_dir, "target.log")
    print(f"launching: {exe}")
    launched = launch_target(
        exe,
        args.target_args,
        wine=not args.no_wine,
        cwd=args.cwd or os.path.dirname(exe),
        log_path=log_path,
    )
    print(f"wrapper pid: {launched.popen.pid}, log: {log_path}")

    try:
        info = find_process_by_exe(
            exe,
            timeout=args.timeout,
            launched_pid=launched.popen.pid,
        )
        if info is None:
            print("error: could not find a process mapping the target", file=sys.stderr)
            print(launched.log_tail(), file=sys.stderr)
            return 2
        launched.target_pid = info.pid
        print(f"target pid: {info.pid} ({info.name})")

        memory = ProcessMemoryBackend(info.pid)
        try:
            if args.wait:
                candidate = wait_for_candidate(
                    memory,
                    target_path=exe,
                    timeout=args.wait,
                )
            else:
                candidate = None

            if candidate is None:
                candidates = scan_pe_candidates(memory, target_path=exe, quick=True)
                if args.json:
                    print(json.dumps([c.to_dict() for c in candidates], indent=2))
                else:
                    print(scan_report_text(candidates))
                if not candidates:
                    return 2
                candidate = candidates[0]

            result = dump_candidate(
                memory,
                candidate,
                output_dir,
                name=safe_name(os.path.splitext(os.path.basename(exe))[0]) + "_unpacked",
                zero_enigma=args.zero_enigma,
                restore_entry=args.entry,
                write_raw=not args.no_raw,
                write_sections=args.sections,
            )
            print()
            print(dump_info_text(candidate, result))
            print(f"wrote {result.output_path}")
            if args.static and result.valid:
                static_report = static_unpack(result.output_path)
                report_path = write_static_report(static_report)
                print(static_report_text(static_report))
                print(f"wrote {report_path}")
            return 0 if result.valid else 1
        finally:
            memory.close()
    finally:
        if not args.keep:
            launched.terminate()
            print("target terminated")
        else:
            print("target left running")


def cmd_list(args: argparse.Namespace) -> int:
    processes = list_processes()
    needle = (args.filter or "").lower()
    for info in processes:
        haystack = f"{info.pid} {info.name} {info.exe or ''} {info.cmdline}".lower()
        if needle and needle not in haystack:
            continue
        print(f"{info.pid:>7}  {info.name:<24}  {info.exe or ''}")
    return 0


def cmd_gui(args: argparse.Namespace) -> int:
    try:
        from .gui import run_gui
    except ImportError as exc:
        print(f"error: GTK3/PyGObject is not available: {exc}", file=sys.stderr)
        return 2
    return run_gui(target=args.target, pid=args.pid)


def cmd_static(args: argparse.Namespace) -> int:
    path = os.path.abspath(os.path.expanduser(args.file))
    if not os.path.isfile(path):
        raise SystemExit(f"error: no such file: {path}")
    try:
        report = static_unpack(path, args.out)
    except (PEError, OSError) as exc:
        raise SystemExit(f"error: {exc}")
    report_path = write_static_report(report)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(static_report_text(report))
        print(f"report    : {report_path}")
    return 0 if report.valid else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="enigma-unpack",
        description="Inspect and dump Enigma Protector-packed Windows PE images from live processes.",
    )
    parser.add_argument("--version", action="version", version=f"enigma-unpack {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    info = subparsers.add_parser("info", help="statically inspect a PE file")
    info.add_argument("file")
    info.add_argument("--json", action="store_true")
    info.set_defaults(func=cmd_info)

    scan = subparsers.add_parser("scan", help="scan a process for PE images")
    scan.add_argument("pid", type=int)
    scan.add_argument("--target", help="path of the original executable, used for scoring")
    scan.add_argument("--all", action="store_true", help="include Wine/system modules")
    scan.add_argument("--quick", action="store_true", help="scan executable and target-backed regions only")
    scan.add_argument("--verbose", action="store_true", help="print per-candidate details")
    scan.add_argument("--limit", type=int, default=10)
    scan.add_argument("--json", action="store_true")
    scan.set_defaults(func=cmd_scan)

    dump = subparsers.add_parser("dump", help="dump and rebuild a PE image from a process")
    dump.add_argument("pid", type=int)
    dump.add_argument("--base", type=lambda value: int(value, 0), help="candidate base address")
    dump.add_argument("--target", help="path of the original executable, used for scoring")
    dump.add_argument("--out", help="output directory")
    dump.add_argument("--all-candidates", type=int, help="dump the N best candidates")
    dump.add_argument("--zero-enigma", action="store_true", help="zero .enigma sections in the rebuilt file")
    dump.add_argument("--entry", type=lambda value: int(value, 0), help="override the entry point RVA")
    dump.add_argument("--sections", action="store_true", help="also write each section as a raw file")
    dump.add_argument("--no-raw", action="store_true", help="skip the raw image dump")
    dump.add_argument("--static", action="store_true", help="rebuild the IAT from the ILT for static analysis")
    dump.add_argument("--json", action="store_true")
    dump.set_defaults(func=cmd_dump)

    run = subparsers.add_parser("run", help="launch a target, wait for unpacking, and dump it")
    run.add_argument("exe")
    run.add_argument("target_args", nargs="*", help="arguments passed to the target")
    run.add_argument("--out", help="output directory")
    run.add_argument("--wait", type=float, default=25.0, help="seconds to wait for an unpacked image")
    run.add_argument("--timeout", type=float, default=60.0, help="seconds to wait for the process")
    run.add_argument("--cwd", help="working directory for the target")
    run.add_argument("--no-wine", action="store_true", help="launch natively instead of through Wine")
    run.add_argument("--keep", action="store_true", help="leave the target running")
    run.add_argument("--zero-enigma", action="store_true")
    run.add_argument("--entry", type=lambda value: int(value, 0))
    run.add_argument("--sections", action="store_true")
    run.add_argument("--no-raw", action="store_true")
    run.add_argument("--static", action="store_true", help="rebuild the IAT from the ILT for static analysis")
    run.add_argument("--json", action="store_true")
    run.set_defaults(func=cmd_run)

    modules = subparsers.add_parser("modules", help="dump file-backed module mappings")
    modules.add_argument("pid", type=int)
    modules.add_argument("--out", help="output directory")
    modules.add_argument("--anonymous", action="store_true", help="include anonymous mappings")
    modules.add_argument("--filter", help="only dump paths containing this text")
    modules.add_argument("--limit", type=int, default=25)
    modules.set_defaults(func=cmd_modules)

    memdump = subparsers.add_parser("memdump", help="dump an arbitrary memory range")
    memdump.add_argument("pid", type=int)
    memdump.add_argument("--base", type=lambda value: int(value, 0), required=True)
    memdump.add_argument("--size", type=lambda value: int(value, 0), required=True)
    memdump.add_argument("--out", required=True)
    memdump.set_defaults(func=cmd_memdump)

    static = subparsers.add_parser("static", help="rebuild a dumped image's IAT for static analysis")
    static.add_argument("file", help="a dumped PE image")
    static.add_argument("--out", help="output path (default: <name>.static.exe)")
    static.add_argument("--json", action="store_true")
    static.set_defaults(func=cmd_static)

    listing = subparsers.add_parser("ps", help="list processes")
    listing.add_argument("--filter")
    listing.set_defaults(func=cmd_list)

    gui = subparsers.add_parser("gui", help="open the GTK3 interface")
    gui.add_argument("--target", help="target executable to preload")
    gui.add_argument("--pid", type=int, help="process id to preload")
    gui.set_defaults(func=cmd_gui)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
