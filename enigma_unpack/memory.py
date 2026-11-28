"""Process memory abstractions, PE candidate scanning, and scoring."""

from __future__ import annotations

import errno
import os
import struct
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .pe import (
    MAX_IMAGE_SIZE,
    PEError,
    PEHeader,
    entropy,
    machine_name,
    parse_pe,
    u32,
)


@dataclass(frozen=True)
class MemoryRegion:
    start: int
    end: int
    perms: str
    offset: int = 0
    inode: int = 0
    path: Optional[str] = None

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def readable(self) -> bool:
        return "r" in self.perms

    @property
    def writable(self) -> bool:
        return "w" in self.perms

    @property
    def executable(self) -> bool:
        return "x" in self.perms

    @property
    def file_backed(self) -> bool:
        return bool(self.path) and not self.path.startswith("[")

    @property
    def anonymous(self) -> bool:
        return not self.file_backed

    def contains(self, address: int, size: int = 1) -> bool:
        return self.start <= address and address + size <= self.end

    def to_dict(self) -> dict:
        return {
            "start": self.start,
            "end": self.end,
            "size": self.size,
            "perms": self.perms,
            "offset": self.offset,
            "inode": self.inode,
            "path": self.path,
        }


class ProcessMemory:
    """Base class for a readable view of another process."""

    pid: int
    regions: list[MemoryRegion]

    def read(self, address: int, size: int) -> bytes:  # pragma: no cover - interface
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def read_exact(self, address: int, size: int) -> bytes:
        if size <= 0:
            return b""
        chunks: list[bytes] = []
        done = 0
        while done < size:
            chunk = self.read(address + done, size - done)
            if not chunk:
                break
            chunks.append(chunk)
            done += len(chunk)
        data = b"".join(chunks)
        if len(data) < size:
            data += b"\0" * (size - len(data))
        return data

    def read_cstring(self, address: int, max_length: int = 512) -> str:
        data = self.read(address, max_length)
        if not data:
            return ""
        return data.split(b"\0", 1)[0].decode("latin-1", "replace")

    def region_for(self, address: int, size: int = 1) -> Optional[MemoryRegion]:
        for region in self.regions:
            if region.contains(address, size):
                return region
        return None

    def readable_regions(self) -> Iterable[MemoryRegion]:
        return (region for region in self.regions if region.readable and region.size > 0)


@dataclass
class Candidate:
    base: int
    header: PEHeader
    region: MemoryRegion
    path: Optional[str]
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    is_main_module: bool = False
    fw_zero_ratio: Optional[float] = None
    entry_entropy: Optional[float] = None
    has_complete_image: bool = False
    import_descriptors: int = 0
    import_ilts: int = 0
    ready: bool = False

    @property
    def size(self) -> int:
        return self.header.size_of_image

    @property
    def section_names(self) -> list[str]:
        return [section.name for section in self.header.sections]

    def to_dict(self) -> dict:
        return {
            "base": self.base,
            "base_hex": f"0x{self.base:x}",
            "size": self.size,
            "path": self.path,
            "score": self.score,
            "reasons": self.reasons,
            "notes": self.notes,
            "is_main_module": self.is_main_module,
            "fw_zero_ratio": self.fw_zero_ratio,
            "entry_entropy": self.entry_entropy,
            "has_complete_image": self.has_complete_image,
            "import_descriptors": self.import_descriptors,
            "import_ilts": self.import_ilts,
            "ready": self.ready,
            "machine": machine_name(self.header.machine),
            "sections": [s.name for s in self.header.sections],
            "entry_point": self.header.address_of_entry_point,
            "image_base": self.header.image_base,
            "header": self.header.to_dict(),
        }


def _is_wine_or_system_path(path: Optional[str]) -> bool:
    if not path:
        return False
    lowered = path.lower().replace("\\", "/")
    markers = (
        "/usr/lib/wine/",
        "/usr/lib/i386-linux-gnu/wine/",
        "/usr/lib/x86_64-linux-gnu/wine/",
        "/system32/",
        "/syswow64/",
        "/windows/",
        "/wine/",
    )
    return any(marker in lowered for marker in markers)


def _is_temp_evb_path(path: Optional[str]) -> bool:
    if not path:
        return False
    lowered = path.lower().replace("\\", "/")
    return "/temp/" in lowered and os.path.basename(lowered).startswith("evb")


def _paths_match(path: Optional[str], target: Optional[str]) -> bool:
    if not path or not target:
        return False
    clean_path = path[:-10] if path.endswith(" (deleted)") else path
    try:
        if os.path.realpath(clean_path) == os.path.realpath(target):
            return True
    except OSError:
        pass
    return os.path.basename(clean_path).lower() == os.path.basename(target).lower()


def _is_loader_like(header: PEHeader) -> bool:
    names = [section.name.lower() for section in header.sections]
    expected = {"code", "data", "bss", ".idata", ".edata", ".reloc", ".rsrc"}
    if header.size_of_image >= 128 * 1024:
        return False
    return len(names) >= 5 and set(names).issubset(expected)


def _sample_zero_ratio(memory: ProcessMemory, address: int, size: int, samples: int = 4, chunk: int = 4096) -> float:
    if size <= 0:
        return 1.0
    ratios: list[float] = []
    for index in range(samples):
        offset = (size - 1) * index // max(1, samples - 1) if samples > 1 else 0
        offset = min(offset, max(0, size - chunk))
        data = memory.read(address + offset, min(chunk, size - offset))
        if not data:
            ratios.append(1.0)
            continue
        zero = data.count(0)
        ratios.append(zero / len(data))
    return sum(ratios) / len(ratios)


def _analyze_import_table(memory: ProcessMemory, candidate: Candidate) -> tuple[int, int]:
    """Return ``(descriptor_count, descriptors_with_ilt)`` for a candidate."""

    directory = candidate.header.directory(1)
    if not directory.present:
        return 0, 0
    data = memory.read(candidate.base + directory.virtual_address, min(directory.size, 0x10000))
    if not data:
        return 0, 0

    descriptors = 0
    with_ilt = 0
    for index in range(min(len(data) // 20, 256)):
        ilt, _timestamp, _forwarder, name, iat = struct.unpack_from("<IIIII", data, index * 20)
        if not (ilt or name or iat):
            break
        descriptors += 1
        if ilt:
            with_ilt += 1
    return descriptors, with_ilt


def score_candidate(
    memory: ProcessMemory,
    candidate: Candidate,
    *,
    target_path: Optional[str] = None,
) -> Candidate:
    header = candidate.header
    path = candidate.path
    score = 0
    reasons: list[str] = []

    names = [section.name.lower() for section in header.sections]
    name_set = set(names)
    complete_image = all(name in name_set for name in (".text", ".rdata", ".data", ".rsrc"))
    candidate.has_complete_image = complete_image

    if _paths_match(path, target_path):
        score += 60
        reasons.append("path matches target")
        candidate.is_main_module = True
    elif path and not _is_wine_or_system_path(path):
        score += 10
        reasons.append("non-system file-backed image")
    elif not path or path.startswith("["):
        score += 5
        reasons.append("anonymous memory image")

    if _is_wine_or_system_path(path):
        score -= 70
        reasons.append("system/Wine module")

    if _is_temp_evb_path(path):
        if complete_image and header.size_of_image >= 1024 * 1024:
            score += 25
            reasons.append("Enigma Virtual Box module with full image")
        else:
            reasons.append("Enigma Virtual Box temp module")

    if complete_image:
        score += 30
        reasons.append("complete PE image (.text/.rdata/.data/.rsrc)")

    if header.image_base == 0x10000000:
        score += 10
        reasons.append("EVB default image base")

    if header.machine in (0x014C, 0x8664):
        score += 10
        reasons.append(f"{machine_name(header.machine)} image")

    if ".text" in name_set:
        score += 15
        reasons.append("has .text")
    if ".rdata" in name_set:
        score += 5
        reasons.append("has .rdata")
    if ".rsrc" in name_set:
        score += 5
        reasons.append("has .rsrc")
    if ".enigma1" in name_set or ".enigma2" in name_set:
        score += 30
        reasons.append("Enigma sections present")
    if ".fw" in name_set or any(name.startswith(".fw") for name in names):
        score += 15
        reasons.append("has .fw section")

    entry_section = header.entry_section()
    if entry_section and entry_section.executable:
        score += 10
        reasons.append("entry in executable section")
    elif header.address_of_entry_point == 0:
        score += 3
        reasons.append("no entry point (DLL)")

    if entry_section is not None and entry_section.executable and entry_section.virtual_size > 0:
        sample = memory.read(
            candidate.base + entry_section.virtual_address,
            min(entry_section.virtual_size, 256 * 1024),
        )
        if sample:
            candidate.entry_entropy = entropy(sample)
            if candidate.entry_entropy < 7.6:
                score += 10
                reasons.append(f"entry section looks like code (entropy {candidate.entry_entropy:.2f})")
            else:
                reasons.append(f"entry section is high entropy (entropy {candidate.entry_entropy:.2f})")

    if header.size_of_image >= 1024 * 1024:
        score += 10
        reasons.append("image >= 1 MiB")
    if header.size_of_image >= 4 * 1024 * 1024:
        score += 5
        reasons.append("image >= 4 MiB")
    if 3 <= header.number_of_sections <= 16:
        score += 5
        reasons.append("section count plausible")
    if header.number_of_sections > 32:
        score -= 15
        reasons.append("many sections")

    if _is_loader_like(header):
        score -= 100
        reasons.append("looks like an Enigma loader stub")

    import_dir = header.directory(1)
    import_section = header.section_for_rva(import_dir.virtual_address) if import_dir.virtual_address else None
    if import_section:
        if import_section.is_enigma:
            score -= 10
            reasons.append("import directory still points into an Enigma section")
        else:
            score += 10
            reasons.append("import directory in a normal section")

    descriptors, with_ilt = _analyze_import_table(memory, candidate)
    candidate.import_descriptors = descriptors
    candidate.import_ilts = with_ilt
    if descriptors:
        if with_ilt:
            score += 15
            reasons.append(f"import lookup tables present ({with_ilt}/{descriptors})")
        else:
            score -= 15
            reasons.append(f"import descriptors have no lookup tables ({descriptors})")

    entry_section = header.entry_section()
    if entry_section and entry_section.is_enigma:
        score += 10
        reasons.append("entry point in Enigma section")

    if header.size_of_image > 256 * 1024 * 1024:
        score -= 20
        reasons.append("image larger than 256 MiB")

    if header.size_of_headers > 0x10000:
        score -= 10
        reasons.append("large headers")

    fw = header.fw_section()
    if fw is not None and fw.virtual_size > 0:
        candidate.fw_zero_ratio = _sample_zero_ratio(memory, candidate.base + fw.virtual_address, fw.virtual_size)
        if candidate.fw_zero_ratio is not None:
            if candidate.fw_zero_ratio > 0.99:
                score -= 40
                candidate.notes.append(".fw is still empty in memory (not unpacked yet?)")
                reasons.append(".fw empty")
            elif candidate.fw_zero_ratio < 0.5:
                score += 20
                candidate.notes.append(".fw contains live data")
                reasons.append(".fw populated")

    candidate.score = score
    candidate.reasons = reasons
    candidate.ready = (
        score >= 80
        and complete_image
        and header.size_of_image >= 1024 * 1024
        and entry_section is not None
        and entry_section.executable
        and candidate.entry_entropy is not None
        and candidate.entry_entropy < 7.6
        and (
            not candidate.is_main_module
            or candidate.import_descriptors == 0
            or candidate.import_ilts > 0
        )
    )
    return candidate


def scan_pe_candidates(
    memory: ProcessMemory,
    *,
    target_path: Optional[str] = None,
    include_system: bool = False,
    max_scan_bytes: int = 512 * 1024 * 1024,
    chunk_size: int = 1024 * 1024,
    max_candidates: int = 256,
    quick: bool = False,
) -> list[Candidate]:
    """Find PE headers in readable process memory.

    The scan is chunked and tolerant of unreadable pages.  Each candidate is
    validated as a PE header and scored; callers normally take the best one.
    """
    found: dict[int, Candidate] = {}
    scanned = 0

    for region in memory.readable_regions():
        if scanned >= max_scan_bytes:
            break
        if region.size <= 0:
            continue
        if not include_system and _is_wine_or_system_path(region.path):
            continue
        if region.path in ("[vvar]", "[vsyscall]", "[vsyscall]"):
            continue
        if quick:
            target_backed = _paths_match(region.path, target_path)
            if not (region.executable or target_backed):
                continue
            if region.size > 128 * 1024 * 1024:
                continue

        region_start = region.start
        region_end = region.end
        position = region_start
        while position < region_end and scanned < max_scan_bytes:
            want = min(chunk_size, region_end - position)
            data = memory.read(position, want)
            if not data:
                position += want
                continue
            scanned += len(data)

            search_from = 0
            while True:
                index = data.find(b"MZ", search_from)
                if index < 0:
                    break
                search_from = index + 2
                address = position + index
                if address + 0x40 > region_end:
                    continue
                if address in found:
                    continue
                try:
                    head = memory.read(address, 0x40)
                    if len(head) < 0x40:
                        continue
                    e_lfanew = u32(head, 0x3C)
                    if e_lfanew < 0x40 or e_lfanew > 0x40000:
                        continue
                    header_len = min(max(0x1000, e_lfanew + 24 + 0x2000), region_end - address)
                    header_data = memory.read(address, header_len)
                    if len(header_data) < 0x100:
                        continue
                    header = parse_pe(header_data, from_memory=True)
                except (PEError, struct.error, ValueError, OSError):
                    continue

                if header.size_of_image <= 0 or header.size_of_image > MAX_IMAGE_SIZE:
                    continue

                # Require the image's virtual range to be at least partly mapped.
                mapped = 0
                for section in header.sections:
                    if memory.region_for(address + section.virtual_address, 1) is not None:
                        mapped += 1
                if mapped == 0:
                    continue

                candidate = Candidate(
                    base=address,
                    header=header,
                    region=region,
                    path=region.path,
                )
                score_candidate(memory, candidate, target_path=target_path)
                found[address] = candidate
                if len(found) >= max_candidates:
                    break

            if len(found) >= max_candidates:
                break
            position += want

        if len(found) >= max_candidates:
            break

    candidates = list(found.values())
    candidates.sort(key=lambda c: (not c.ready, -c.score, c.base))
    return candidates


def best_candidate(candidates: Iterable[Candidate]) -> Optional[Candidate]:
    best: Optional[Candidate] = None
    for candidate in candidates:
        key = (candidate.ready, candidate.score, -candidate.base)
        if best is None or key > (best.ready, best.score, -best.base):
            best = candidate
    return best


def candidate_summary(candidate: Candidate) -> str:
    sections = ",".join(section.name for section in candidate.header.sections[:8])
    if len(candidate.header.sections) > 8:
        sections += ",..."
    path = candidate.path or "[anonymous]"
    return (
        f"0x{candidate.base:08x}  {candidate.size / (1024 * 1024):7.2f} MiB  "
        f"score={candidate.score:>4}  {machine_name(candidate.header.machine):<5}  "
        f"ep=0x{candidate.header.address_of_entry_point:08x}  "
        f"{path}  [{sections}]"
    )
