"""Static cleanup for memory-dumped PE images.

A live-process dump keeps the loader's resolved import address table: every
``FirstThunk`` slot points at a real function address in the dumping process.
That is correct for the process but useless to a static analyzer in another
process. This module rewrites each IAT from the import lookup table (``ILT``),
so the file again looks like an ordinary unbound PE whose IAT holds hint/name
RVAs.

Only the IAT is touched. Sections, the entry point, the import descriptors,
and the resource directory stay where the dump put them.
"""

from __future__ import annotations

import json
import os
import struct
from dataclasses import dataclass, field
from typing import Optional

from .pe import PEHeader, PEError, parse_pe_file, validate_pe_bytes

IMAGE_IMPORT_DESCRIPTOR_SIZE = 20
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT = 11


@dataclass
class ImportReport:
    index: int
    dll: str
    ilt_rva: int
    iat_rva: int
    entries: int = 0
    rebuilt: int = 0
    status: str = "ok"
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "dll": self.dll,
            "ilt_rva": self.ilt_rva,
            "iat_rva": self.iat_rva,
            "entries": self.entries,
            "rebuilt": self.rebuilt,
            "status": self.status,
            "note": self.note,
        }


@dataclass
class StaticReport:
    input_path: str
    output_path: str
    imports: list[ImportReport] = field(default_factory=list)
    total_entries: int = 0
    total_rebuilt: int = 0
    notes: list[str] = field(default_factory=list)
    valid: bool = False
    validation_error: Optional[str] = None
    import_map_path: Optional[str] = None
    symbol_count: int = 0

    def to_dict(self) -> dict:
        return {
            "input_path": self.input_path,
            "output_path": self.output_path,
            "imports": [item.to_dict() for item in self.imports],
            "total_entries": self.total_entries,
            "total_rebuilt": self.total_rebuilt,
            "notes": self.notes,
            "valid": self.valid,
            "validation_error": self.validation_error,
            "import_map_path": self.import_map_path,
            "symbol_count": self.symbol_count,
        }

    def to_text(self) -> str:
        lines = [
            f"input     : {self.input_path}",
            f"output    : {self.output_path}",
            f"imports   : {len(self.imports)} DLL(s), {self.total_rebuilt}/{self.total_entries} slot(s) rebuilt",
            f"valid PE  : {'yes' if self.valid else 'no'}",
        ]
        if self.validation_error:
            lines.append(f"error     : {self.validation_error}")
        for item in self.imports:
            marker = "ok" if item.status == "ok" else item.status
            lines.append(f"  {item.dll or '?':24} {item.rebuilt:5}/{item.entries:<5} {marker}")
        if self.import_map_path:
            lines.append(f"symbols   : {self.import_map_path} ({self.symbol_count} entries)")
        if self.notes:
            lines.append("notes     :")
            lines.extend(f"  - {note}" for note in self.notes)
        return "\n".join(lines)


def _read_cstring(data: bytes, offset: int, limit: int = 512) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("latin-1", "replace")


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _descriptor_offsets(data: bytes, header: PEHeader) -> tuple[int, int]:
    directory = header.directory(IMAGE_DIRECTORY_ENTRY_IMPORT)
    if not directory.present:
        return 0, 0
    start = header.rva_to_file_offset(directory.virtual_address)
    if start is None:
        return 0, 0
    return start, start + directory.size


def rebuild_imports(data: bytearray, header: PEHeader) -> list[ImportReport]:
    """Copy every ILT entry into the matching IAT slot.

    Returns one report per import descriptor. Descriptors without an ILT are
    reported as ``unrebuildable`` and left untouched.
    """

    start, end = _descriptor_offsets(bytes(data), header)
    reports: list[ImportReport] = []
    if not start:
        return reports

    cursor = start
    index = 0
    while cursor + IMAGE_IMPORT_DESCRIPTOR_SIZE <= end and index < 4096:
        descriptor = bytes(data[cursor : cursor + IMAGE_IMPORT_DESCRIPTOR_SIZE])
        ilt_rva, timestamp, forwarder, name_rva, iat_rva = struct.unpack("<IIIII", descriptor)
        if not (ilt_rva or name_rva or iat_rva):
            break

        name_offset = header.rva_to_file_offset(name_rva)
        dll = _read_cstring(bytes(data), name_offset) if name_offset is not None else ""
        report = ImportReport(index=index, dll=dll, ilt_rva=ilt_rva, iat_rva=iat_rva)

        if not ilt_rva:
            report.status = "unrebuildable"
            report.note = "OriginalFirstThunk is zero; names were not preserved"
            reports.append(report)
            cursor += IMAGE_IMPORT_DESCRIPTOR_SIZE
            index += 1
            continue

        ilt_offset = header.rva_to_file_offset(ilt_rva)
        iat_offset = header.rva_to_file_offset(iat_rva)
        if ilt_offset is None or iat_offset is None:
            report.status = "missing"
            report.note = "ILT or IAT RVA is not backed by file data"
            reports.append(report)
            cursor += IMAGE_IMPORT_DESCRIPTOR_SIZE
            index += 1
            continue

        pointer_size = header.pointer_size
        max_entries = 1 << 16
        for slot in range(max_entries):
            entry_offset = ilt_offset + slot * pointer_size
            if entry_offset + pointer_size > len(data):
                report.status = "truncated"
                report.note = f"ILT ends after {slot} entries"
                break
            entry = _u32(data, entry_offset) if pointer_size == 4 else struct.unpack_from("<Q", data, entry_offset)[0]
            if entry == 0:
                break
            target_offset = iat_offset + slot * pointer_size
            if target_offset + pointer_size > len(data):
                report.status = "truncated"
                report.note = f"IAT ends after {slot} entries"
                break
            if pointer_size == 4:
                struct.pack_into("<I", data, target_offset, entry & 0xFFFFFFFF)
            else:
                struct.pack_into("<Q", data, target_offset, entry)
            report.entries += 1
            report.rebuilt += 1

        # A bound timestamp would make the loader skip normal resolution.
        struct.pack_into("<I", data, cursor + 4, 0)
        struct.pack_into("<I", data, cursor + 8, 0)

        reports.append(report)
        cursor += IMAGE_IMPORT_DESCRIPTOR_SIZE
        index += 1

    return reports


def _clear_bound_imports(data: bytearray, header: PEHeader) -> None:
    directory = header.directory(IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT)
    if not directory.present:
        return
    # The directory is a pair of RVAs in the optional header. Clearing it is
    # enough; the old bytes can stay where they are.
    offset = header.optional_header_offset + 112 + IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT * 8
    if offset + 8 <= len(data):
        struct.pack_into("<II", data, offset, 0, 0)


def import_symbols(header: PEHeader, data: bytes) -> list[tuple[int, str, str]]:
    """Return ``(iat_va, dll, symbol)`` for every named import."""

    start, end = _descriptor_offsets(data, header)
    symbols: list[tuple[int, str, str]] = []
    if not start:
        return symbols

    cursor = start
    index = 0
    pointer_size = header.pointer_size
    while cursor + IMAGE_IMPORT_DESCRIPTOR_SIZE <= end and index < 4096:
        ilt_rva, _timestamp, _forwarder, name_rva, iat_rva = struct.unpack_from(
            "<IIIII", data, cursor
        )
        if not (ilt_rva or name_rva or iat_rva):
            break
        name_offset = header.rva_to_file_offset(name_rva)
        dll = _read_cstring(data, name_offset) if name_offset is not None else ""
        ilt_offset = header.rva_to_file_offset(ilt_rva) if ilt_rva else None
        if ilt_offset is not None:
            for slot in range(1 << 16):
                entry_offset = ilt_offset + slot * pointer_size
                if entry_offset + pointer_size > len(data):
                    break
                if pointer_size == 4:
                    entry = _u32(data, entry_offset)
                    ordinal_mask = 0x80000000
                    rva_mask = 0x7FFFFFFF
                else:
                    entry = struct.unpack_from("<Q", data, entry_offset)[0]
                    ordinal_mask = 0x8000000000000000
                    rva_mask = 0x7FFFFFFFFFFFFFFF
                if entry == 0:
                    break
                if entry & ordinal_mask:
                    symbol = f"#{entry & 0xFFFF}"
                else:
                    hint_offset = header.rva_to_file_offset(entry & rva_mask)
                    symbol = _read_cstring(data, hint_offset + 2) if hint_offset is not None else "?"
                va = header.image_base + iat_rva + slot * pointer_size
                symbols.append((va, dll, symbol))
        cursor += IMAGE_IMPORT_DESCRIPTOR_SIZE
        index += 1
    return symbols


def write_import_map(header: PEHeader, data: bytes, path: str) -> tuple[str, int]:
    symbols = import_symbols(header, data)
    with open(path, "w", encoding="utf-8") as handle:
        for va, dll, symbol in symbols:
            handle.write(f"{va:08x}  {dll}!{symbol}\n")
    return path, len(symbols)


def static_unpack(input_path: str, output_path: Optional[str] = None) -> StaticReport:
    header = parse_pe_file(input_path)
    with open(input_path, "rb") as handle:
        data = bytearray(handle.read())

    if output_path is None:
        stem, extension = os.path.splitext(input_path)
        output_path = f"{stem}.static{extension or '.exe'}"

    imports = rebuild_imports(data, header)
    _clear_bound_imports(data, header)

    report = StaticReport(
        input_path=input_path,
        output_path=output_path,
        imports=imports,
        total_entries=sum(item.entries for item in imports),
        total_rebuilt=sum(item.rebuilt for item in imports),
    )
    report.notes.append("IAT slots were rewritten from the import lookup table")
    if any(item.status == "unrebuildable" for item in imports):
        report.notes.append("some descriptors had no ILT; their live addresses were kept")

    with open(output_path, "wb") as handle:
        handle.write(data)

    map_path = os.path.splitext(output_path)[0] + ".imports.txt"
    try:
        map_path, count = write_import_map(header, bytes(data), map_path)
        report.import_map_path = map_path
        report.symbol_count = count
    except OSError as exc:
        report.notes.append(f"could not write import map: {exc}")

    try:
        validate_pe_bytes(bytes(data))
        report.valid = True
    except PEError as exc:
        report.validation_error = str(exc)

    return report


def static_report_text(report: StaticReport) -> str:
    return report.to_text()


def write_static_report(report: StaticReport, path: Optional[str] = None) -> str:
    if path is None:
        stem = os.path.splitext(report.output_path)[0]
        if stem.endswith(".static"):
            stem = stem[: -len(".static")]
        path = stem + ".static.json"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report.to_dict(), handle, indent=2)
        handle.write("\n")
    return path
