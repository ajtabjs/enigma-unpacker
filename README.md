# enigma-unpack

A small, self-contained Enigma Protector inspection and dumping toolkit for
Windows PE images running under Wine or natively on Windows. It provides a
command-line interface and a GTK3 desktop interface, and it is based on the
process-dumping approach used by the `MegaDumper` fork in
`../MegaDumper/`.

The tool does not need .NET. The core is plain Python; GTK3 is optional.

## What it does

- Reads a target PE file and reports Enigma indicators, section layout, entropy,
  packed-data size, and the state of `.fw`, `.enigma1`, and `.enigma2`.
- Launches a target under Wine (or attaches to an existing process).
- Scans readable process memory for valid PE headers, scores each candidate,
  and identifies the main module, Enigma Virtual Box modules, and embedded
  images.
- Rebuilds a file-layout PE from the live image, repacking sections by virtual
  size so decrypted data is preserved even when the on-disk raw data was zero.
- Rebuilds the import address table from the import lookup table and writes an
  address-to-symbol import map, so the result can be loaded into a static
  analyzer instead of carrying live loader addresses.
- Writes the rebuilt PE, the raw in-memory image, an optional per-section dump,
  and a JSON report.
- Dumps file-backed module mappings using contiguous runs only. This avoids the
  reference implementation's behavior of merging distant mappings that share a
  path, which produced module sizes measured in gigabytes for Wine processes.
- Provides `memdump` for arbitrary address ranges and a GUI with process,
  candidate, detail, and log panes.

## Requirements

- Python 3.10 or newer.
- Linux: `/proc` mounted, `ptrace` permitted (`kernel.yama.ptrace_scope=0` or
  root), and Wine if the target is a Windows executable.
- Optional GUI: PyGObject with GTK 3 (`python3-gi`, `gir1.2-gtk-3.0`).
- Optional Windows: the Win32 backend uses `OpenProcess`, `VirtualQueryEx`, and
  `ReadProcessMemory` through `ctypes`; no extra packages.

## Install and run

From this directory:

```sh
chmod +x enigma-unpack
./enigma-unpack --help
```

Or install it:

```sh
python3 -m pip install -e .
enigma-unpack --help
```

The GUI is started with:

```sh
./enigma-unpack gui
```

## CLI

### Static inspection

```sh
./enigma-unpack info "/path/to/target.exe"
./enigma-unpack info target.exe --json
```

Reports the PE header, section table with per-section entropy, Enigma sections,
the import directory location, overlay size, and packed-data entropy.

### Scan a live process

```sh
./enigma-unpack scan 1234 --target "/path/to/target.exe"
./enigma-unpack scan 1234 --target "/path/to/target.exe" --verbose --limit 10
./enigma-unpack scan 1234 --all          # include Wine/system modules
./enigma-unpack scan 1234 --json
```

Candidates are ordered by readiness and score. `--verbose` prints per-candidate
details such as the import directory, IAT directory, and `.fw` state.

### Dump a candidate

```sh
./enigma-unpack dump 1234 --target "/path/to/target.exe" --out ./dump
./enigma-unpack dump 1234 --base 0x400000 --out ./dump
./enigma-unpack dump 1234 --all-candidates 5 --out ./dump
./enigma-unpack dump 1234 --sections --out ./dump
./enigma-unpack dump 1234 --zero-enigma --out ./dump
./enigma-unpack dump 1234 --static --out ./dump
```

Output files:

- `<name>_<base>.dumped.exe` - rebuilt PE with fresh file offsets.
- `<name>_<base>.image.bin` - raw `SizeOfImage` bytes from the process.
- `<name>_<base>.report.json` - candidate, reconstruction, validation, and file
  information.
- `<name>_<base>.sections/` - one raw file per section when `--sections` is set.
- `<name>_<base>.dumped.static.exe` - IAT rebuilt from the ILT when `--static`
  is set.
- `<name>_<base>.dumped.static.imports.txt` - `<iat-va>  DLL!Function` map.
- `<name>_<base>.dumped.static.json` - import rebuild report.

### Static cleanup

```sh
./enigma-unpack static ./dump/game.dumped.exe
./enigma-unpack static ./dump/game.dumped.exe --out ./dump/game.static.exe
```

`static` rewrites every import address table slot from the matching import
lookup table. A normal unbound PE stores hint/name RVAs in both tables; a live
dump stores resolved loader addresses in the IAT. Rebuilding makes the imports
readable to Ghidra, IDA, radare2, and other static tools. It also writes
`<name>.imports.txt` with one `IAT address  DLL!Function` line per import and a
JSON report.

The command cannot recover names when a descriptor has no ILT. Those entries
are reported as `unrebuildable` and their live addresses are left untouched.

### Launch, wait, and dump

```sh
./enigma-unpack run "/path/to/target.exe" --out ./dump --wait 25
./enigma-unpack run "/path/to/target.exe" --out ./dump --wait 25 --static
```

The launcher starts the target through Wine, waits for a process that maps the
target, polls for a ready PE candidate, dumps it, and terminates the target
unless `--keep` is given. `--no-wine` launches natively. `--cwd` controls the
target working directory. `--timeout` controls how long to wait for the process.

### Modules and raw ranges

```sh
./enigma-unpack modules 1234 --out ./modules
./enigma-unpack modules 1234 --out ./modules --filter AreYouFw
./enigma-unpack modules 1234 --out ./modules --anonymous
./enigma-unpack memdump 1234 --base 0x653000 --size 0x1000 --out rdata.bin
./enigma-unpack ps --filter wine
```

`modules` writes `modules.json`, `modules.txt`, and one `.bin` per contiguous
file-backed run.

## GUI

`./enigma-unpack gui --target "/path/to/target.exe"` opens the GTK3 interface.

- **Target executable** - file picker and target path.
- **Launch & dump** - starts the target under Wine, waits for a ready main
  image, dumps it into `enigma-dumps/launch-<timestamp>/`, and leaves the game
  running.
- **Processes** - filtered by the target path when one is set; select a row and
  click **Attach & scan**.
- **Candidates** - base, image size, score, machine, and backing path.
- **Details** - full candidate report, including Enigma sections and `.fw`
  runtime state.
- **Log** - scan, launch, dump, and validation messages.
- **Dump best / Dump selected / Dump modules** - write artifacts to `enigma-dumps`.
- **Zero .enigma sections** - zeroes `.enigma1`/`.enigma2` in the rebuilt file.
- **Rebuild imports for static analysis** - runs the same IAT/ILT cleanup as
  `static` after each dump and writes the import map.

The GUI detaches from the process when the window closes. A launched target can
be stopped with **Terminate**.

## How it works

### Process backends

`process_linux.py` parses `/proc/<pid>/maps`, opens `/proc/<pid>/mem`, and uses
`ptrace(PTRACE_ATTACH)` only when a read fails. `process_windows.py` mirrors the
same `ProcessMemory` interface with `VirtualQueryEx` and `ReadProcessMemory`.
Both expose `read`, `read_exact`, `region_for`, and `readable_regions`.

### PE discovery and scoring

`memory.py` walks readable regions in chunks and looks for `MZ` signatures with
a bounded `e_lfanew`, a valid `PE\0\0` signature, a supported optional-header
magic, sane section alignment, and at least one mapped section. Candidates are
scored on:

- path match with the target,
- system/Wine path penalties,
- Enigma Virtual Box temp modules and full-image detection,
- presence of `.text`, `.rdata`, `.data`, `.rsrc`, `.fw`, `.enigma1`, `.enigma2`,
- entry-point section and its entropy,
- image size and section count,
- `.fw` runtime zero ratio,
- import directory placement and whether descriptors still carry an ILT,
- import/entry placement inside Enigma sections.

A candidate is marked `ready` when it has a complete image, a plausible size,
an executable entry section, and entry-section entropy below 7.6. For the main
module, readiness also requires at least one import descriptor with an ILT when
imports are present. This waits out both a still-encrypted stub and the early
loader table whose descriptors point only at a resolved IAT. `.fw` is reported
separately because some builds leave it zero permanently.

### PE reconstruction

`pe.py` parses the DOS header, COFF header, optional header, data directories,
and section table. `reconstruct_pe` writes a new header area, copies each section
from `base + VirtualAddress` using `VirtualSize` (falling back to `RawSize`),
aligns the new raw offsets to `FileAlignment`, updates each section header's
`SizeOfRawData` and `PointerToRawData`, and recomputes `SizeOfImage` and
`SizeOfHeaders`. The result is validated with the same parser before being
reported as valid.

This preserves decrypted code and data that is present in memory but absent or
zeroed in the on-disk file. It is a dump-and-rebuild tool, not a full Enigma
import/relocation reconstructor; see the limitations below.

### Static cleanup

`static.py` handles the difference between a live image and a static one. In a
live process the loader has already written function addresses into every IAT
slot. In a normal PE file those slots still hold hint/name RVAs from the ILT, and
the loader fills them at load time. `static_unpack` copies ILT entries into the
IAT for each descriptor, clears bound-import timestamps, and writes:

- the rebuilt PE,
- an import map of `IAT VA  DLL!Function`,
- a JSON report with per-DLL entry counts and any descriptors that could not be
  rebuilt.

It does not invent a missing ILT. A DLL dumped after its loader discarded the
lookup table (some Enigma Virtual Box modules do this) remains
`unrebuildable`; its live addresses are preserved but cannot be named from the
file alone.

### Enigma and Enigma Virtual Box indicators

`enigma.py` checks for `.enigma1`/`.enigma2` sections, imports or TLS inside an
Enigma section, an entry point inside an Enigma section, large high-entropy
packed data, a high-entropy overlay, and a large zeroed `.fw` section.

At runtime, an Enigma Virtual Box package often loads extracted modules from
`%TEMP%\evb*.tmp`. These are scored as full-image modules when they contain
`.text`, `.rdata`, `.data`, and `.rsrc`, and their mappings can be dumped even
after the temp file has been truncated or deleted.

## Test target notes

The reference target used during development is the PvZ Waste build of
`AreYouFw.exe` (96,604,160 bytes, PE32 i386, Enigma 7.90-style layout):

- Image base `0x00400000`, entry `0x0021ebf2`, 9 sections.
- `.fw` is 20 MiB and entirely zero on disk; at runtime only a few kilobytes
  near offset `0x53000` are live.
- `.enigma1` is 72,818,688 bytes of packed data at entropy 6.82.
- `.enigma2` contains an embedded Delphi loader PE at `0x01b67000`.
- Under Wine, an Enigma Virtual Box module appears at `0x10000000` from an
  `evb*.tmp` mapping, with a complete `.text/.rdata/.data/.rsrc/.reloc` image.
- The main module's `.text` and `.rdata` contain decrypted PvZ code and strings
  (`c:\Popcap\Lawn\releasefinal\PlantsVsZombies.pdb`), so the main module is
  the primary dump.
- Without a `properties/resources.xml` in the working directory, the game stops
  at `FATAL ERROR: Resource file not found: properties\resources.xml`. Providing
  a minimal `properties/resources.xml` in the working directory lets it reach
  the title screen and load a profile, so the dump can be taken from a fully
  running game. The file is a target-specific workaround, not part of the
  unpacker.
- `.fw` stays almost entirely zero even after the game is running (about 4.5 KiB
  of live data near offset `0x53000`), so it is not the game payload for this
  build. The decrypted game code and strings are in the main module's `.text`
  and `.rdata`.
- The main module's import table has two phases. At the title screen the import
  directory is at RVA `0x179e000` inside `.enigma2`, with 18 descriptors and no
  ILTs. Once the game starts, it is at RVA `0x29747c` inside `.rdata`, with 10
  descriptors, 10 ILTs, and 276 named imports. The scanner prefers the second
  form; `static` rebuilds all 276 IAT slots from the ILTs and writes the symbol
  map.
- The package's virtual `BASS2.dll` is mapped at `0x0c700000` and exports
  `BASS.dll`; it can be dumped like any other candidate. A dumped main module
  plus that DLL still crashes on its own (`c0000005`) because the reconstructed
  images carry live IAT pointers and the package's relocations are stripped.
  Full standalone reconstruction would need import-table rebuilding and
  relocation repair.

A typical run:

```sh
./enigma-unpack run "/path/to/AreYouFw.exe" \
  --out /tmp/enigma-dump --wait 20
```

The default choice is the main module at `0x00400000`. Use
`scan --verbose` and `dump --base ...` to inspect the embedded Delphi loader or
the Enigma Virtual Box module as well.

If the target expects files relative to its working directory, pass `--cwd`.
For this PvZ build, running from a directory that contains a minimal
`properties/resources.xml` lets the game reach the title screen before dumping.

## Static artifacts

The reference target's cleaned image, import map, and virtual DLL dumps are
described in [`artifacts/README.md`](artifacts/README.md). The binaries are
ignored by git; that directory is local output for the analysis agent.

## Limitations

- This is a memory dumper and PE image rebuilder, not a complete Enigma
  unpacker. It can rebuild an IAT from an existing ILT, but it does not
  reconstruct a missing ILT, resolve stolen imports, rebuild stripped
  relocations, or decrypt `.enigma1` offline.
- The static image is meant for analysis and recompilation. It still has no
  relocations and may not run outside the original loader; some virtual DLLs
  (for example `BASS2.dll`) are dumped without an ILT and cannot be rebuilt
  statically.
- The main module's import table changes while the target initializes. Early in
  startup it can point into an Enigma section and contain descriptors with no
  ILT; later it points into `.rdata` with full lookup tables. The scanner treats
  the early form as not ready, so give the target time to finish loading before
  dumping.
- `.fw` data is only present if the target populated it before the dump.
- Enigma Virtual Box virtual files are not extracted as a filesystem; only
  modules that are mapped into the process are visible.
- The Windows backend is provided for parity but was developed and tested on
  Linux/Wine.
- Reading another process's memory needs `ptrace` permission. If a read fails,
  the tool attempts `PTRACE_ATTACH`; run as root or set
  `kernel.yama.ptrace_scope=0` if that is not permitted.
- Wine process discovery inspects all `/proc/*/maps` for the target path because
  the wrapper process may not be the process that maps the executable.

## Project layout

```
enigma-unpack/
  enigma-unpack              launcher script
  pyproject.toml
  enigma_unpack/
    __init__.py
    __main__.py
    cli.py                   argparse front end
    gui.py                   GTK3 front end
    pe.py                    PE parser and reconstruction
    memory.py                maps, scanning, scoring
    enigma.py                static/runtime Enigma analysis
    process_linux.py         /proc backend, Wine launch/discovery
    process_windows.py       Win32 backend
    dumper.py                dump orchestration and reports
    static.py                IAT rebuild and import map for static analysis
  tests/
    test_pe.py               synthetic PE round-trip, scan, and IAT tests
```

## Tests

```sh
python3 -m unittest discover -s tests -v
```

The tests build a minimal PE32 in memory, parse it, rebuild it from a fake
loaded image, validate the result, and exercise candidate scanning and system
module filtering.

## Reference

The design follows the [`MegaDumper` fork](https://github.com/ajtabjs/MegaDumper), in particular
its `MegaDumper.Cli` project, `IProcessBackend` split, and `PeModule`
reconstruction. This implementation fixes the fork's path-grouping behavior for
modules and adds Enigma-specific scoring, reports, a Python CLI, and a GTK3
interface.
