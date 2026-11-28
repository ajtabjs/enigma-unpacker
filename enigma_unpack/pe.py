"""PE parsing, validation, and reconstruction from a live process image.

The structures here are intentionally dependency-free.  They cover the subset
of the PE format needed to find an unpacked image in memory, read its section
table, and write a clean file back out.
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from typing import Iterable, Optional


IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_FILE_MACHINE_ARMNT = 0x01C4

IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_DLL = 0x2000

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

DIRECTORY_NAMES = (
    "export",
    "import",
    "resource",
    "exception",
    "security",
    "basereloc",
    "debug",
    "architecture",
    "globalptr",
    "tls",
    "load_config",
    "bound_import",
    "iat",
    "delay_import",
    "clr",
    "reserved",
)

MAX_IMAGE_SIZE = 512 * 1024 * 1024
MAX_SECTIONS = 96


class PEError(ValueError):
    """Raised when a byte range does not contain a usable PE image."""


def u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def align(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) // alignment * alignment


def is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    result = 0.0
    for count in counts:
        if count:
            p = count / total
            result -= p * math.log2(p)
    return result


def printable_name(raw: bytes) -> str:
    text = raw.split(b"\0", 1)[0].decode("latin-1", "replace")
    return "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in text)


@dataclass(frozen=True)
class Section:
    index: int
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int

    @property
    def virtual_end(self) -> int:
        return self.virtual_address + (self.virtual_size or self.raw_size)

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_EXECUTE)

    @property
    def readable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_READ)

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_WRITE)

    @property
    def code(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_CNT_CODE)

    @property
    def bss(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA)

    @property
    def is_enigma(self) -> bool:
        return self.name.lower().startswith(".enigma")

    @property
    def is_fw(self) -> bool:
        return self.name.lower() == ".fw" or self.name.lower().startswith(".fw")

    def contains_rva(self, rva: int) -> bool:
        size = self.virtual_size or self.raw_size
        return self.virtual_address <= rva < self.virtual_address + size

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "name": self.name,
            "virtual_address": self.virtual_address,
            "virtual_size": self.virtual_size,
            "raw_offset": self.raw_offset,
            "raw_size": self.raw_size,
            "characteristics": self.characteristics,
            "executable": self.executable,
            "writable": self.writable,
        }


@dataclass(frozen=True)
class DataDirectory:
    index: int
    name: str
    virtual_address: int
    size: int

    @property
    def present(self) -> bool:
        return self.virtual_address != 0 or self.size != 0

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "name": self.name,
            "virtual_address": self.virtual_address,
            "size": self.size,
        }


@dataclass
class PEHeader:
    offset: int
    machine: int
    number_of_sections: int
    timestamp: int
    characteristics: int
    optional_magic: int
    address_of_entry_point: int
    image_base: int
    section_alignment: int
    file_alignment: int
    size_of_image: int
    size_of_headers: int
    subsystem: int
    dll_characteristics: int
    number_of_rva_and_sizes: int
    optional_header_offset: int
    optional_header_size: int
    section_table_offset: int
    sections: list[Section] = field(default_factory=list)
    directories: list[DataDirectory] = field(default_factory=list)

    @property
    def is_64bit(self) -> bool:
        return self.optional_magic == 0x20B

    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & IMAGE_FILE_DLL)

    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & IMAGE_FILE_EXECUTABLE_IMAGE)

    @property
    def image_end(self) -> int:
        return self.image_base + self.size_of_image

    @property
    def pointer_size(self) -> int:
        return 8 if self.is_64bit else 4

    def section_for_rva(self, rva: int) -> Optional[Section]:
        for section in self.sections:
            if section.contains_rva(rva):
                return section
        return None

    def section_by_name(self, name: str) -> Optional[Section]:
        wanted = name.lower()
        for section in self.sections:
            if section.name.lower() == wanted:
                return section
        return None

    def enigma_sections(self) -> list[Section]:
        return [s for s in self.sections if s.is_enigma]

    def fw_section(self) -> Optional[Section]:
        return next((s for s in self.sections if s.is_fw), None)

    def rva_to_file_offset(self, rva: int) -> Optional[int]:
        if rva < self.size_of_headers:
            return rva
        section = self.section_for_rva(rva)
        if section is None:
            return None
        offset = section.raw_offset + (rva - section.virtual_address)
        if offset >= section.raw_offset + section.raw_size:
            return None
        return offset

    def directory(self, index: int) -> DataDirectory:
        if 0 <= index < len(self.directories):
            return self.directories[index]
        return DataDirectory(index, DIRECTORY_NAMES[index] if index < len(DIRECTORY_NAMES) else "?", 0, 0)

    def entry_section(self) -> Optional[Section]:
        return self.section_for_rva(self.address_of_entry_point)

    def to_dict(self) -> dict:
        return {
            "offset": self.offset,
            "machine": self.machine,
            "machine_name": machine_name(self.machine),
            "number_of_sections": self.number_of_sections,
            "timestamp": self.timestamp,
            "characteristics": self.characteristics,
            "is_dll": self.is_dll,
            "is_64bit": self.is_64bit,
            "address_of_entry_point": self.address_of_entry_point,
            "image_base": self.image_base,
            "section_alignment": self.section_alignment,
            "file_alignment": self.file_alignment,
            "size_of_image": self.size_of_image,
            "size_of_headers": self.size_of_headers,
            "subsystem": self.subsystem,
            "number_of_rva_and_sizes": self.number_of_rva_and_sizes,
            "sections": [s.to_dict() for s in self.sections],
            "directories": [d.to_dict() for d in self.directories if d.present],
        }


def machine_name(machine: int) -> str:
    return {
        IMAGE_FILE_MACHINE_I386: "i386",
        IMAGE_FILE_MACHINE_AMD64: "amd64",
        IMAGE_FILE_MACHINE_ARM64: "arm64",
        IMAGE_FILE_MACHINE_ARMNT: "armnt",
    }.get(machine, f"0x{machine:04x}")


def parse_pe(data: bytes, *, from_memory: bool = False) -> PEHeader:
    """Parse a PE header from *data*.

    For file data the raw section ranges are checked against the buffer.  For a
    memory image the raw ranges refer to the on-disk layout and cannot be
    checked against the in-memory bytes, so only the header itself is bounded.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEError("missing MZ signature")

    e_lfanew = u32(data, 0x3C)
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data):
        raise PEError("invalid e_lfanew")

    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise PEError("missing PE signature")

    machine, number_of_sections, timestamp, _sym_ptr, _sym_count, optional_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    if not (1 <= number_of_sections <= MAX_SECTIONS):
        raise PEError("section count out of range")
    if optional_size < 64 or optional_size > 0x2000:
        raise PEError("optional header size out of range")

    optional_offset = e_lfanew + 24
    if optional_offset + optional_size > len(data):
        raise PEError("truncated optional header")

    magic = u16(data, optional_offset)
    if magic not in (0x10B, 0x20B):
        raise PEError("unsupported optional header magic")

    is_64 = magic == 0x20B
    entry = u32(data, optional_offset + 16)
    image_base = u64(data, optional_offset + 24) if is_64 else u32(data, optional_offset + 28)
    section_alignment = u32(data, optional_offset + 32)
    file_alignment = u32(data, optional_offset + 36)
    size_of_image = u32(data, optional_offset + 56)
    size_of_headers = u32(data, optional_offset + 60)
    subsystem = u16(data, optional_offset + 68)
    dll_characteristics = u16(data, optional_offset + 70)
    number_of_rva_and_sizes = u32(data, optional_offset + (108 if is_64 else 92))

    if not (0 < size_of_image <= MAX_IMAGE_SIZE):
        raise PEError("size of image out of range")
    if not (0x40 <= size_of_headers <= 16 * 1024 * 1024):
        raise PEError("size of headers out of range")
    if not is_power_of_two(section_alignment) or not (0x200 <= section_alignment <= 0x100000):
        raise PEError("invalid section alignment")
    if not is_power_of_two(file_alignment) or not (0x200 <= file_alignment <= 0x10000):
        raise PEError("invalid file alignment")
    if entry >= size_of_image and entry != 0:
        raise PEError("entry point outside image")

    section_table_offset = optional_offset + optional_size
    section_table_end = section_table_offset + number_of_sections * 40
    if section_table_end > len(data):
        raise PEError("truncated section table")

    directories: list[DataDirectory] = []
    directory_offset = optional_offset + (112 if is_64 else 96)
    count = min(number_of_rva_and_sizes, 16)
    for index in range(count):
        offset = directory_offset + index * 8
        if offset + 8 > optional_offset + optional_size:
            break
        rva, size = struct.unpack_from("<II", data, offset)
        directories.append(
            DataDirectory(index, DIRECTORY_NAMES[index] if index < len(DIRECTORY_NAMES) else "?", rva, size)
        )
    while len(directories) < 16:
        index = len(directories)
        directories.append(DataDirectory(index, DIRECTORY_NAMES[index], 0, 0))

    sections: list[Section] = []
    for index in range(number_of_sections):
        base = section_table_offset + index * 40
        name = printable_name(data[base:base + 8])
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", data, base + 8)
        section_characteristics = u32(data, base + 36)

        if virtual_address >= size_of_image and virtual_size != 0:
            raise PEError(f"section {name!r} virtual address outside image")
        if virtual_size > MAX_IMAGE_SIZE or raw_size > MAX_IMAGE_SIZE:
            raise PEError(f"section {name!r} size out of range")
        if not from_memory and raw_size:
            if raw_offset + raw_size > len(data):
                raise PEError(f"section {name!r} raw data outside file")

        sections.append(
            Section(
                index=index,
                name=name,
                virtual_size=virtual_size,
                virtual_address=virtual_address,
                raw_size=raw_size,
                raw_offset=raw_offset,
                characteristics=section_characteristics,
            )
        )

    if not any(s.executable and s.virtual_size for s in sections):
        raise PEError("no executable section")

    return PEHeader(
        offset=e_lfanew,
        machine=machine,
        number_of_sections=number_of_sections,
        timestamp=timestamp,
        characteristics=characteristics,
        optional_magic=magic,
        address_of_entry_point=entry,
        image_base=image_base,
        section_alignment=section_alignment,
        file_alignment=file_alignment,
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        subsystem=subsystem,
        dll_characteristics=dll_characteristics,
        number_of_rva_and_sizes=number_of_rva_and_sizes,
        optional_header_offset=optional_offset,
        optional_header_size=optional_size,
        section_table_offset=section_table_offset,
        sections=sections,
        directories=directories,
    )


def parse_pe_file(path: str) -> PEHeader:
    with open(path, "rb") as handle:
        data = handle.read()
    return parse_pe(data)


@dataclass
class ReconstructionInfo:
    size_of_headers: int
    size_of_image: int
    file_size: int
    entry_point: int
    original_entry_point: int
    section_layout: list[dict]
    zero_enigma: bool
    notes: list[str]


def reconstruct_pe(
    memory,
    base: int,
    header: PEHeader,
    *,
    zero_enigma: bool = False,
    restore_entry: Optional[int] = None,
) -> tuple[bytes, ReconstructionInfo]:
    """Read a PE image from *memory* and rebuild a file-layout copy.

    Sections are repacked at fresh file offsets, so sections whose virtual size
    is larger than their raw size (or whose raw data was zeroed by a packer) are
    written in full from the live image.
    """
    file_alignment = header.file_alignment or 0x200
    section_alignment = header.section_alignment or 0x1000

    section_table_end = header.section_table_offset + len(header.sections) * 40
    size_of_headers = align(max(header.size_of_headers, section_table_end), file_alignment)
    if size_of_headers <= 0:
        size_of_headers = align(section_table_end, file_alignment)

    output = bytearray(size_of_headers)
    header_bytes = memory.read(base, min(header.size_of_headers, size_of_headers))
    output[: len(header_bytes)] = header_bytes

    layout: list[dict] = []
    notes: list[str] = []
    cursor = size_of_headers

    for section in header.sections:
        entry = {
            "index": section.index,
            "name": section.name,
            "virtual_address": section.virtual_address,
            "virtual_size": section.virtual_size,
            "raw_offset": section.raw_offset,
            "raw_size": section.raw_size,
            "new_raw_offset": 0,
            "new_raw_size": 0,
            "copied": 0,
            "zeroed": False,
        }

        if section.virtual_size == 0 and section.raw_size == 0:
            layout.append(entry)
            continue

        copy_size = section.virtual_size or section.raw_size
        copy_size = min(copy_size, MAX_IMAGE_SIZE)
        if copy_size <= 0:
            layout.append(entry)
            continue

        new_offset = align(cursor, file_alignment)
        new_size = align(copy_size, file_alignment)
        entry["new_raw_offset"] = new_offset
        entry["new_raw_size"] = new_size

        if zero_enigma and section.is_enigma:
            data = b"\0" * copy_size
            entry["zeroed"] = True
        else:
            data = memory.read(base + section.virtual_address, copy_size)
            if len(data) < copy_size:
                data = data + b"\0" * (copy_size - len(data))
                notes.append(
                    f"section {section.name!r}: short read, padded {copy_size - len(data)} bytes"
                )

        if new_offset + new_size > len(output):
            output.extend(b"\0" * (new_offset + new_size - len(output)))
        output[new_offset:new_offset + len(data)] = data
        entry["copied"] = len(data)
        cursor = new_offset + new_size

        section_header = header.section_table_offset + section.index * 40
        struct.pack_into("<I", output, section_header + 16, new_size)
        struct.pack_into("<I", output, section_header + 20, new_offset)
        layout.append(entry)

    virtual_end = max(
        (s.virtual_address + (s.virtual_size or s.raw_size) for s in header.sections),
        default=0,
    )
    size_of_image = align(max(header.size_of_image, virtual_end), section_alignment)
    if size_of_image > MAX_IMAGE_SIZE:
        size_of_image = MAX_IMAGE_SIZE
        notes.append("size of image clamped to 512 MiB")

    original_entry = header.address_of_entry_point
    entry_point = original_entry
    if restore_entry is not None and restore_entry != 0:
        entry_section = header.section_for_rva(restore_entry)
        if entry_section is not None:
            entry_point = restore_entry
            notes.append(f"entry point restored to 0x{restore_entry:x}")

    struct.pack_into("<I", output, header.optional_header_offset + 16, entry_point)
    struct.pack_into("<I", output, header.optional_header_offset + 56, size_of_image)
    struct.pack_into("<I", output, header.optional_header_offset + 60, size_of_headers)

    return bytes(output), ReconstructionInfo(
        size_of_headers=size_of_headers,
        size_of_image=size_of_image,
        file_size=len(output),
        entry_point=entry_point,
        original_entry_point=original_entry,
        section_layout=layout,
        zero_enigma=zero_enigma,
        notes=notes,
    )


def validate_pe_bytes(data: bytes) -> PEHeader:
    header = parse_pe(data)
    for section in header.sections:
        if section.raw_size and section.raw_offset + section.raw_size > len(data):
            raise PEError(f"section {section.name!r} points outside rebuilt file")
    return header


def summarize_sections(header: PEHeader) -> str:
    lines = ["idx  name        va          vsize       raw_off     raw_size    flags"]
    for section in header.sections:
        flags = "".join(
            [
                "R" if section.readable else "-",
                "W" if section.writable else "-",
                "X" if section.executable else "-",
                "C" if section.code else "-",
                "B" if section.bss else "-",
            ]
        )
        lines.append(
            f"{section.index:>3}  {section.name:<10}  0x{section.virtual_address:08x}  "
            f"0x{section.virtual_size:08x}  0x{section.raw_offset:08x}  "
            f"0x{section.raw_size:08x}  {flags}"
        )
    return "\n".join(lines)
