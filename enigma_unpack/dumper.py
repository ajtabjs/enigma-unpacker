"""Dump orchestration: rebuild PE images, raw ranges, and module maps."""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .enigma import analyze_candidate, analyze_file
from .memory import Candidate, ProcessMemory, candidate_summary, scan_pe_candidates
from .pe import (
    PEHeader,
    ReconstructionInfo,
    entropy,
    machine_name,
    reconstruct_pe,
    validate_pe_bytes,
)


def safe_name(text: str, fallback: str = "image") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("._")
    return cleaned or fallback


@dataclass
class DumpResult:
    candidate: Candidate
    output_path: str
    raw_path: Optional[str]
    report_path: str
    info: ReconstructionInfo
    valid: bool
    validation_error: Optional[str] = None
    section_paths: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "candidate": self.candidate.to_dict(),
            "output_path": self.output_path,
            "raw_path": self.raw_path,
            "report_path": self.report_path,
            "valid": self.valid,
            "validation_error": self.validation_error,
            "section_paths": self.section_paths,
            "reconstruction": {
                "size_of_headers": self.info.size_of_headers,
                "size_of_image": self.info.size_of_image,
                "file_size": self.info.file_size,
                "entry_point": self.info.entry_point,
                "original_entry_point": self.info.original_entry_point,
                "zero_enigma": self.info.zero_enigma,
                "notes": self.info.notes,
                "sections": self.info.section_layout,
            },
        }


def dump_candidate(
    memory: ProcessMemory,
    candidate: Candidate,
    output_dir: str,
    *,
    name: Optional[str] = None,
    zero_enigma: bool = False,
    restore_entry: Optional[int] = None,
    write_raw: bool = True,
    write_sections: bool = False,
) -> DumpResult:
    os.makedirs(output_dir, exist_ok=True)

    stem = name or safe_name(os.path.splitext(os.path.basename(candidate.path or "image"))[0])
    stem = f"{stem}_{candidate.base:08x}"

    image, info = reconstruct_pe(
        memory,
        candidate.base,
        candidate.header,
        zero_enigma=zero_enigma,
        restore_entry=restore_entry,
    )

    output_path = os.path.join(output_dir, f"{stem}.dumped.exe")
    with open(output_path, "wb") as handle:
        handle.write(image)

    valid = True
    validation_error: Optional[str] = None
    try:
        validate_pe_bytes(image)
    except Exception as exc:  # noqa: BLE001 - report, do not abort
        valid = False
        validation_error = str(exc)

    raw_path: Optional[str] = None
    if write_raw:
        raw_path = os.path.join(output_dir, f"{stem}.image.bin")
        raw = memory.read(candidate.base, candidate.header.size_of_image)
        if len(raw) < candidate.header.size_of_image:
            raw += b"\0" * (candidate.header.size_of_image - len(raw))
        with open(raw_path, "wb") as handle:
            handle.write(raw)

    section_paths: list[str] = []
    if write_sections:
        sections_dir = os.path.join(output_dir, f"{stem}.sections")
        os.makedirs(sections_dir, exist_ok=True)
        for section in candidate.header.sections:
            size = max(section.virtual_size, section.raw_size)
            if size <= 0:
                continue
            data = memory.read(candidate.base + section.virtual_address, size)
            if len(data) < size:
                data += b"\0" * (size - len(data))
            section_path = os.path.join(
                sections_dir,
                f"{section.index:02d}_{safe_name(section.name, 'section')}.bin",
            )
            with open(section_path, "wb") as handle:
                handle.write(data)
            section_paths.append(section_path)

    report_path = os.path.join(output_dir, f"{stem}.report.json")
    report = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "pid": memory.pid,
        "candidate": candidate.to_dict(),
        "candidate_text": analyze_candidate(memory, candidate),
        "reconstruction": {
            "size_of_headers": info.size_of_headers,
            "size_of_image": info.size_of_image,
            "file_size": info.file_size,
            "entry_point": info.entry_point,
            "original_entry_point": info.original_entry_point,
            "zero_enigma": info.zero_enigma,
            "notes": info.notes,
            "sections": info.section_layout,
        },
        "validation": {"valid": valid, "error": validation_error},
        "files": {
            "image": output_path,
            "raw": raw_path,
            "sections": section_paths,
        },
    }
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)

    return DumpResult(
        candidate=candidate,
        output_path=output_path,
        raw_path=raw_path,
        report_path=report_path,
        info=info,
        valid=valid,
        validation_error=validation_error,
        section_paths=section_paths,
    )


def _contiguous_runs(regions: Iterable) -> list[list]:
    ordered = sorted(regions, key=lambda region: region.start)
    runs: list[list] = []
    for region in ordered:
        if runs and runs[-1][-1].end == region.start:
            runs[-1].append(region)
        else:
            runs.append([region])
    return runs


def dump_modules(
    memory: ProcessMemory,
    output_dir: str,
    *,
    include_anonymous: bool = False,
    path_filter: Optional[str] = None,
) -> list[dict]:
    """Dump file-backed modules using contiguous mappings only.

    Unlike the reference implementation this never merges mappings that are far
    apart just because they share a path, which produced module sizes measured
    in gigabytes for Wine processes.
    """
    os.makedirs(output_dir, exist_ok=True)
    groups: dict[str, list] = {}
    for region in memory.regions:
        if region.size <= 0:
            continue
        if region.file_backed:
            groups.setdefault(region.path, []).append(region)
        elif include_anonymous:
            groups.setdefault(f"[anon 0x{region.start:x} {region.perms}]", []).append(region)

    report: list[dict] = []
    needle = (path_filter or "").lower()
    for path, regions in sorted(groups.items(), key=lambda item: min(r.start for r in item[1])):
        if needle and needle not in path.lower():
            continue
        for run_index, run in enumerate(_contiguous_runs(regions)):
            start = run[0].start
            end = run[-1].end
            size = end - start
            if size <= 0 or size > 512 * 1024 * 1024:
                continue
            base_name = safe_name(os.path.splitext(os.path.basename(path.rstrip("/")))[0] or "region")
            stem = f"{base_name}_{start:08x}"
            if run_index:
                stem += f"_{run_index}"
            out_path = os.path.join(output_dir, stem + ".bin")
            data = memory.read(start, size)
            if len(data) < size:
                data += b"\0" * (size - len(data))
            with open(out_path, "wb") as handle:
                handle.write(data)
            report.append(
                {
                    "path": path,
                    "start": start,
                    "end": end,
                    "size": size,
                    "file": out_path,
                    "regions": [region.to_dict() for region in run],
                }
            )

    with open(os.path.join(output_dir, "modules.json"), "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)

    lines = ["start        end          size        file                          source"]
    for entry in report:
        lines.append(
            f"0x{entry['start']:08x}   0x{entry['end']:08x}   0x{entry['size']:08x}   "
            f"{os.path.basename(entry['file']):<29} {entry['path']}"
        )
    with open(os.path.join(output_dir, "modules.txt"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return report


def dump_region(memory: ProcessMemory, start: int, size: int, output_path: str) -> int:
    data = memory.read(start, size)
    with open(output_path, "wb") as handle:
        handle.write(data)
    return len(data)


def wait_for_candidate(
    memory: ProcessMemory,
    *,
    target_path: Optional[str],
    timeout: float = 30.0,
    poll: float = 1.0,
) -> Optional[Candidate]:
    deadline = time.time() + timeout
    best_main: Optional[Candidate] = None
    best_any: Optional[Candidate] = None
    while time.time() < deadline:
        candidates = scan_pe_candidates(
            memory,
            target_path=target_path,
            include_system=False,
            max_scan_bytes=128 * 1024 * 1024,
            quick=True,
        )
        if candidates:
            if target_path is None:
                ready = next((candidate for candidate in candidates if candidate.ready), None)
                if ready is not None:
                    return ready
            else:
                ready_main = next(
                    (candidate for candidate in candidates if candidate.ready and candidate.is_main_module),
                    None,
                )
                if ready_main is not None:
                    return ready_main
                main = next((candidate for candidate in candidates if candidate.is_main_module), None)
                if main is not None and (best_main is None or main.score > best_main.score):
                    best_main = main

            current = candidates[0]
            if best_any is None or (current.ready, current.score) > (best_any.ready, best_any.score):
                best_any = current
        time.sleep(poll)
    return best_main or best_any


def dump_info_text(candidate: Candidate, result: DumpResult) -> str:
    header = candidate.header
    lines = [
        "candidate : " + candidate_summary(candidate),
        "machine   : " + machine_name(header.machine),
        "image base: 0x%08x" % header.image_base,
        "image size: 0x%x (%.2f MiB)" % (header.size_of_image, header.size_of_image / (1024 * 1024)),
        "entry     : 0x%x" % header.address_of_entry_point,
        "output    : " + result.output_path,
        "valid PE  : " + ("yes" if result.valid else f"no ({result.validation_error})"),
        "file size : %d bytes" % result.info.file_size,
        "notes     : " + ("; ".join(result.info.notes) if result.info.notes else "-"),
    ]
    return "\n".join(lines)


def scan_report_text(candidates: list[Candidate]) -> str:
    if not candidates:
        return "no PE candidates found"
    lines = [
        "base        size        score  ready  imports  machine  entry       path",
        "----------  ----------  -----  -----  -------  -------  ----------  ----",
    ]
    for candidate in candidates:
        imports = (
            f"{candidate.import_ilts}/{candidate.import_descriptors}"
            if candidate.import_descriptors
            else "-"
        )
        lines.append(
            f"0x{candidate.base:08x}  {candidate.size / (1024 * 1024):9.2f}M  "
            f"{candidate.score:>5}  {'yes' if candidate.ready else 'no ':>5}  "
            f"{imports:>7}  {machine_name(candidate.header.machine):<7}  "
            f"0x{candidate.header.address_of_entry_point:08x}  {candidate.path or '[anonymous]'}"
        )
    return "\n".join(lines)
