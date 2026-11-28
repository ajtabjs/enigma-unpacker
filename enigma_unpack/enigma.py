"""Static and runtime Enigma Protector indicators."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

from .memory import Candidate, ProcessMemory
from .pe import PEHeader, Section, entropy, machine_name, parse_pe, parse_pe_file


@dataclass
class StaticReport:
    path: str
    file_size: int
    header: PEHeader
    is_enigma: bool
    confidence: int
    reasons: list[str] = field(default_factory=list)
    enigma_sections: list[Section] = field(default_factory=list)
    fw_section: Optional[Section] = None
    fw_raw_zero_ratio: Optional[float] = None
    overlay_size: int = 0
    overlay_entropy: float = 0.0
    packed_data_size: int = 0
    packed_data_entropy: float = 0.0
    import_section: Optional[Section] = None
    entry_section: Optional[Section] = None
    tls_section: Optional[Section] = None

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "file_size": self.file_size,
            "is_enigma": self.is_enigma,
            "confidence": self.confidence,
            "reasons": self.reasons,
            "machine": machine_name(self.header.machine),
            "image_base": self.header.image_base,
            "size_of_image": self.header.size_of_image,
            "entry_point": self.header.address_of_entry_point,
            "enigma_sections": [s.to_dict() for s in self.enigma_sections],
            "fw_section": self.fw_section.to_dict() if self.fw_section else None,
            "fw_raw_zero_ratio": self.fw_raw_zero_ratio,
            "overlay_size": self.overlay_size,
            "overlay_entropy": round(self.overlay_entropy, 3),
            "packed_data_size": self.packed_data_size,
            "packed_data_entropy": round(self.packed_data_entropy, 3),
            "import_section": self.import_section.name if self.import_section else None,
            "entry_section": self.entry_section.name if self.entry_section else None,
            "tls_section": self.tls_section.name if self.tls_section else None,
            "sections": [s.to_dict() for s in self.header.sections],
            "directories": [d.to_dict() for d in self.header.directories if d.present],
        }

    def to_text(self) -> str:
        lines = [
            f"File:        {self.path}",
            f"Size:        {self.file_size:,} bytes ({self.file_size / (1024 * 1024):.2f} MiB)",
            f"Machine:     {machine_name(self.header.machine)}",
            f"Image base:  0x{self.header.image_base:08x}",
            f"Image size:  0x{self.header.size_of_image:x} ({self.header.size_of_image / (1024 * 1024):.2f} MiB)",
            f"Entry point: 0x{self.header.address_of_entry_point:x}"
            + (f"  ({self.entry_section.name})" if self.entry_section else ""),
            f"Enigma:      {'yes' if self.is_enigma else 'no'} (confidence {self.confidence})",
        ]
        if self.reasons:
            lines.append("Reasons:")
            for reason in self.reasons:
                lines.append(f"  - {reason}")
        lines.append("")
        lines.append("Sections:")
        lines.append("  idx  name        va          vsize       raw_off     raw_size    entropy  flags")
        for section in self.header.sections:
            flags = "".join(
                [
                    "R" if section.readable else "-",
                    "W" if section.writable else "-",
                    "X" if section.executable else "-",
                ]
            )
            section_entropy = self._section_entropy(section)
            lines.append(
                f"  {section.index:>3}  {section.name:<10}  0x{section.virtual_address:08x}  "
                f"0x{section.virtual_size:08x}  0x{section.raw_offset:08x}  "
                f"0x{section.raw_size:08x}  {section_entropy:6.2f}   {flags}"
            )
        if self.enigma_sections:
            lines.append("")
            lines.append("Enigma sections: " + ", ".join(s.name for s in self.enigma_sections))
        if self.fw_section:
            lines.append(
                f".fw:         va=0x{self.fw_section.virtual_address:x} "
                f"vsize=0x{self.fw_section.virtual_size:x} "
                f"raw_zero_ratio={self.fw_raw_zero_ratio:.3f}"
            )
        lines.append("")
        lines.append(f"Packed data: {self.packed_data_size:,} bytes, entropy {self.packed_data_entropy:.2f}")
        lines.append(f"Overlay:     {self.overlay_size:,} bytes, entropy {self.overlay_entropy:.2f}")
        return "\n".join(lines)

    def _section_entropy(self, section: Section) -> float:
        if not hasattr(self, "_file_data") or not self._file_data:
            return 0.0
        start = section.raw_offset
        end = min(len(self._file_data), start + min(section.raw_size, 1024 * 1024))
        if start >= end:
            return 0.0
        return entropy(self._file_data[start:end])


def analyze_file(path: str) -> StaticReport:
    with open(path, "rb") as handle:
        data = handle.read()
    header = parse_pe(data)

    enigma_sections = [section for section in header.sections if section.is_enigma]
    fw_section = header.fw_section()
    import_dir = header.directory(1)
    import_section = header.section_for_rva(import_dir.virtual_address) if import_dir.virtual_address else None
    entry_section = header.entry_section()
    tls_dir = header.directory(9)
    tls_section = header.section_for_rva(tls_dir.virtual_address) if tls_dir.virtual_address else None

    raw_end = header.size_of_headers
    for section in header.sections:
        if section.raw_size:
            raw_end = max(raw_end, section.raw_offset + section.raw_size)
    overlay_size = max(0, len(data) - raw_end)
    overlay_data = data[raw_end:raw_end + 1024 * 1024] if overlay_size else b""

    packed_size = sum(section.raw_size for section in enigma_sections)
    packed_sample = b""
    for section in enigma_sections:
        if section.raw_size:
            start = section.raw_offset
            end = min(len(data), start + min(section.raw_size, 1024 * 1024))
            packed_sample = data[start:end]
            if packed_sample:
                break
    packed_entropy = entropy(packed_sample) if packed_sample else 0.0

    fw_raw_zero_ratio = None
    if fw_section and fw_section.raw_size:
        start = fw_section.raw_offset
        end = min(len(data), start + fw_section.raw_size)
        raw = data[start:end]
        if raw:
            fw_raw_zero_ratio = raw.count(0) / len(raw)

    confidence = 0
    reasons: list[str] = []

    if enigma_sections:
        confidence += 40
        reasons.append("section names: " + ", ".join(s.name for s in enigma_sections))
    if import_section and import_section.is_enigma:
        confidence += 25
        reasons.append(f"import directory is inside {import_section.name}")
    if entry_section and entry_section.is_enigma:
        confidence += 20
        reasons.append(f"entry point is inside {entry_section.name}")
    if tls_section and tls_section.is_enigma:
        confidence += 10
        reasons.append(f"TLS directory is inside {tls_section.name}")
    if packed_size > 5 * 1024 * 1024 and packed_entropy > 6.8:
        confidence += 20
        reasons.append(f"large high-entropy packed section ({packed_entropy:.2f})")
    if overlay_size > 5 * 1024 * 1024 and entropy(overlay_data) > 6.8:
        confidence += 15
        reasons.append(f"large high-entropy overlay ({entropy(overlay_data):.2f})")
    if fw_section and fw_section.virtual_size > 1024 * 1024:
        confidence += 10
        if fw_raw_zero_ratio is not None and fw_raw_zero_ratio > 0.99:
            reasons.append(".fw is zero on disk and populated at runtime")
        else:
            reasons.append(".fw is a large runtime section")

    report = StaticReport(
        path=path,
        file_size=len(data),
        header=header,
        is_enigma=confidence >= 40,
        confidence=confidence,
        reasons=reasons,
        enigma_sections=enigma_sections,
        fw_section=fw_section,
        fw_raw_zero_ratio=fw_raw_zero_ratio,
        overlay_size=overlay_size,
        overlay_entropy=entropy(overlay_data) if overlay_data else 0.0,
        packed_data_size=packed_size,
        packed_data_entropy=packed_entropy,
        import_section=import_section,
        entry_section=entry_section,
        tls_section=tls_section,
    )
    report._file_data = data  # type: ignore[attr-defined]
    return report


def analyze_candidate(memory: ProcessMemory, candidate: Candidate) -> str:
    header = candidate.header
    lines = [
        f"Candidate base: 0x{candidate.base:08x}",
        f"Path:           {candidate.path or '[anonymous]'}",
        f"Score:          {candidate.score}",
        f"Reasons:        {', '.join(candidate.reasons) if candidate.reasons else '-'}",
        f"Machine:        {machine_name(header.machine)}",
        f"Image base:     0x{header.image_base:08x}",
        f"Image size:     0x{header.size_of_image:x}",
        f"Entry point:    0x{header.address_of_entry_point:x}",
    ]
    if candidate.notes:
        lines.append("Notes:")
        lines.extend(f"  - {note}" for note in candidate.notes)

    enigma_sections = header.enigma_sections()
    if enigma_sections:
        lines.append("Enigma sections: " + ", ".join(s.name for s in enigma_sections))

    import_dir = header.directory(1)
    import_section = header.section_for_rva(import_dir.virtual_address) if import_dir.virtual_address else None
    if import_section:
        lines.append(f"Import directory: RVA 0x{import_dir.virtual_address:x} ({import_section.name})")
    else:
        lines.append(f"Import directory: RVA 0x{import_dir.virtual_address:x} (unmapped)")

    iat_dir = header.directory(12)
    iat_section = header.section_for_rva(iat_dir.virtual_address) if iat_dir.virtual_address else None
    if iat_section:
        lines.append(f"IAT directory:    RVA 0x{iat_dir.virtual_address:x} ({iat_section.name})")

    fw = header.fw_section()
    if fw:
        sample = memory.read(candidate.base + fw.virtual_address, min(fw.virtual_size, 64 * 1024))
        if sample:
            zero_ratio = sample.count(0) / len(sample)
            lines.append(
                f".fw runtime:      va=0x{fw.virtual_address:x} vsize=0x{fw.virtual_size:x} "
                f"first64k_zero={zero_ratio:.3f} entropy={entropy(sample):.2f}"
            )
    return "\n".join(lines)
