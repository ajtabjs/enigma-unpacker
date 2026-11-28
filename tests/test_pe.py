"""Synthetic PE construction and core round-trip tests."""

from __future__ import annotations

import os
import struct
import tempfile
import unittest

from enigma_unpack.memory import MemoryRegion, ProcessMemory, scan_pe_candidates
from enigma_unpack.pe import (
    PEError,
    entropy,
    parse_pe,
    reconstruct_pe,
    validate_pe_bytes,
)
from enigma_unpack.static import rebuild_imports, static_unpack


def build_pe32(payload: bytes = b"\x90" * 16) -> bytes:
    file_alignment = 0x200
    section_alignment = 0x1000
    headers_size = 0x200
    section_raw_offset = 0x200
    section_raw_size = 0x200
    image_size = 0x2000
    entry = 0x1000
    image_base = 0x400000

    data = bytearray(section_raw_offset + section_raw_size)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"

    # COFF header
    struct.pack_into("<HHIIIHH", data, 0x84, 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)

    optional = 0x98
    struct.pack_into("<H", data, optional + 0, 0x10B)
    struct.pack_into("<I", data, optional + 16, entry)
    struct.pack_into("<I", data, optional + 20, 0x1000)
    struct.pack_into("<I", data, optional + 24, 0x2000)
    struct.pack_into("<I", data, optional + 28, image_base)
    struct.pack_into("<I", data, optional + 32, section_alignment)
    struct.pack_into("<I", data, optional + 36, file_alignment)
    struct.pack_into("<I", data, optional + 56, image_size)
    struct.pack_into("<I", data, optional + 60, headers_size)
    struct.pack_into("<H", data, optional + 68, 3)
    struct.pack_into("<I", data, optional + 92, 16)

    section = optional + 0xE0
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x1000, 0x1000, section_raw_size, section_raw_offset)
    struct.pack_into("<I", data, section + 36, 0x60000020)

    data[section_raw_offset:section_raw_offset + len(payload)] = payload
    return bytes(data)


def build_pe32_with_imports() -> bytes:
    """A two-section PE with one KERNEL32!ExitProcess import.

    The IAT starts out holding a live-process address, which is what a dump
    looks like before static cleanup.
    """

    data = bytearray(0x600)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"

    struct.pack_into("<HHIIIHH", data, 0x84, 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)

    optional = 0x98
    struct.pack_into("<H", data, optional + 0, 0x10B)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<I", data, optional + 20, 0x1000)
    struct.pack_into("<I", data, optional + 24, 0x2000)
    struct.pack_into("<I", data, optional + 28, 0x400000)
    struct.pack_into("<I", data, optional + 32, 0x1000)
    struct.pack_into("<I", data, optional + 36, 0x200)
    struct.pack_into("<I", data, optional + 56, 0x3000)
    struct.pack_into("<I", data, optional + 60, 0x200)
    struct.pack_into("<H", data, optional + 68, 3)
    struct.pack_into("<I", data, optional + 92, 16)

    # Data directory 1: import table at RVA 0x2000, 0x100 bytes.
    struct.pack_into("<II", data, optional + 96 + 1 * 8, 0x2000, 0x100)

    section = optional + 0xE0
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x1000, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020)

    section += 40
    data[section:section + 8] = b".idata\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x1000, 0x2000, 0x200, 0x400)
    struct.pack_into("<I", data, section + 36, 0xC0000040)

    data[0x200:0x210] = b"\x90" * 16

    # Import descriptor, ILT, IAT, DLL name, and hint/name.
    struct.pack_into("<IIIII", data, 0x400, 0x2030, 0, 0, 0x2070, 0x2050)
    struct.pack_into("<II", data, 0x430, 0x2090, 0)
    struct.pack_into("<II", data, 0x450, 0x7B123456, 0)
    data[0x470:0x47D] = b"KERNEL32.dll\0"
    struct.pack_into("<H", data, 0x490, 0)
    data[0x492:0x49E] = b"ExitProcess\0"

    return bytes(data)


class FakeMemory(ProcessMemory):
    def __init__(self, base: int, data: bytes, path: str = "/tmp/sample.exe"):
        self.pid = 1234
        self.base = base
        self.data = data
        self.regions = [MemoryRegion(base, base + max(len(data), 0x2000), "rwxp", 0, 1, path)]
        self.closed = False

    def read(self, address: int, size: int) -> bytes:
        offset = address - self.base
        if offset < 0 or offset >= len(self.data):
            return b""
        return self.data[offset:offset + size]

    def close(self) -> None:
        self.closed = True


class PETests(unittest.TestCase):
    def test_parse_minimal_pe(self) -> None:
        header = parse_pe(build_pe32())
        self.assertEqual(header.machine, 0x014C)
        self.assertEqual(header.image_base, 0x400000)
        self.assertEqual(header.size_of_image, 0x2000)
        self.assertEqual(header.sections[0].name, ".text")
        self.assertEqual(header.address_of_entry_point, 0x1000)
        self.assertTrue(header.sections[0].executable)

    def test_parse_rejects_garbage(self) -> None:
        with self.assertRaises(PEError):
            parse_pe(b"MZ" + b"\0" * 100)

    def test_entropy_bounds(self) -> None:
        self.assertEqual(entropy(b""), 0.0)
        self.assertEqual(entropy(b"\0" * 4096), 0.0)
        self.assertAlmostEqual(entropy(bytes(range(256))), 8.0, places=6)

    def test_reconstruct_round_trip(self) -> None:
        original = build_pe32(b"\x90" * 32)
        loaded = bytearray(0x1200)
        loaded[: len(original)] = original
        loaded[0x1000:0x1200] = original[0x200:0x400]
        header = parse_pe(original)
        memory = FakeMemory(0x400000, bytes(loaded))
        image, info = reconstruct_pe(memory, 0x400000, header)
        self.assertEqual(info.entry_point, 0x1000)
        rebuilt = validate_pe_bytes(image)
        self.assertEqual(rebuilt.sections[0].virtual_address, 0x1000)
        self.assertEqual(image[0x200:0x220], b"\x90" * 32)
        self.assertGreaterEqual(info.file_size, 0x400)

    def test_scan_finds_image(self) -> None:
        original = build_pe32()
        memory = FakeMemory(0x500000, b"\0" * 0x100 + original)
        candidates = scan_pe_candidates(memory, target_path="/tmp/sample.exe")
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0].base, 0x500100)
        self.assertGreater(candidates[0].score, 0)
        self.assertTrue(candidates[0].is_main_module)

    def test_scan_skips_system_modules(self) -> None:
        original = build_pe32()
        memory = FakeMemory(0x500000, original, path="/usr/lib/wine/i386-windows/kernel32.dll")
        candidates = scan_pe_candidates(memory)
        self.assertEqual(candidates, [])

    def test_rebuild_imports_copies_ilt_to_iat(self) -> None:
        data = bytearray(build_pe32_with_imports())
        header = parse_pe(bytes(data))
        reports = rebuild_imports(data, header)
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0].dll, "KERNEL32.dll")
        self.assertEqual(reports[0].rebuilt, 1)
        self.assertEqual(struct.unpack_from("<I", data, 0x450)[0], 0x2090)

    def test_static_unpack_writes_valid_pe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = os.path.join(tmp, "sample.dumped.exe")
            target = os.path.join(tmp, "sample.static.exe")
            with open(source, "wb") as handle:
                handle.write(build_pe32_with_imports())
            report = static_unpack(source, target)
            self.assertTrue(report.valid)
            self.assertEqual(report.total_rebuilt, 1)
            with open(target, "rb") as handle:
                rebuilt = validate_pe_bytes(handle.read())
            self.assertEqual(rebuilt.number_of_sections, 2)


if __name__ == "__main__":
    unittest.main()
