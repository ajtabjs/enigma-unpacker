# Unpacked artifacts

These files were produced locally from a live Wine process and are intentionally
not committed to git. They are here so a static-analysis or recompilation agent
can work from a clean image instead of the packed executable.

## Files

| File | Size | SHA-256 |
| --- | ---: | --- |
| `game.static.exe` | 24,797,184 | `92805536699ad2e689001accbb384a2147c9146060d87f15704a4717b7822157` |
| `game.static.imports.txt` | 9.8 KiB | `5499972bde6898274bff0db6278a62d3a556d751a88d691554ddf2377a4b0e27` |
| `game.static.json` | 2.3 KiB | `f1527784ce5e88d535022d043241d37ae526f7ec7c8d64b016b88b47ec7395a3` |
| `game.dump.json` | 9.3 KiB | `0a8973477d639876a84bb3cd0cb552280777ffb80e3c73d390e1ffaf6f087e05` |
| `BASS2.dll` | 262,656 | `8afde2d0c628b7c73a1fe5e496edb8764df1be167863e87527bba08af5148aee` |
| `gdi42.dll` | 2,493,952 | `94bd6b9e950cb985009ad67d885d50de5118c354aad46f2ee8e8436737da65ed` |

`game.static.exe` is the main PvZ module, dumped at image base `0x400000` and
rebuilt with fresh file offsets. Its import address table was rewritten from the
import lookup table, so the 276 imports are named again:

- 10 DLLs: KERNEL32, USER32, WININET, WINMM, WSOCK32, BASS2, ADVAPI32, SHELL32,
  ole32, OLEAUT32.
- `game.static.imports.txt` lists `IAT VA  DLL!Function` for every slot.
- `game.static.json` is the import-rebuild report.
- `game.dump.json` is the candidate/reconstruction report from the live dump.

## Image facts

- PE32 i386, 9 sections, `SizeOfImage=0x017a6000`.
- Entry point RVA `0x0021ebf2` (`.text`), a Delphi `WinMain` thunk that calls
  `0x0022e8f1` and jumps to `0x0021ea12`.
- TLS directory RVA `0x001766000`; callback table at RVA `0x001766044` points to
  `0x001799ee4` in `.enigma2`.
- Sections: `.text`, `.rdata`, `.data`, `.rsrc`, `.icode`, `.fw`, `.icode`,
  `.enigma1`, `.enigma2`.
- The `.text` and `.rdata` content is decrypted and contains PvZ code and
  strings (`c:\Popcap\Lawn\releasefinal\PlantsVsZombies.pdb`).
- `.fw` is 20 MiB and almost entirely zero; only about 4.5 KiB near
  `0x53000` are live.
- `.enigma1` and `.enigma2` are small loader remnants retained because the TLS
  callback and some initialization code still point into them.

## What is and is not clean

Clean:

- decrypted `.text`, `.rdata`, `.data`, `.rsrc`;
- valid section table and resource directory;
- import descriptors and ILTs;
- IAT slots rewritten to hint/name RVAs;
- named import map.

Not clean:

- relocations are stripped; the image is not safely relocatable;
- `.enigma1`/`.enigma2` loader code is still present;
- `.fw` is mostly zero and not a game payload;
- Enigma Virtual Box files (`properties/resources.xml`, data archives, etc.) are
  not extracted;
- `BASS2.dll` has no ILT in its dump, so its imports cannot be named from the
  file alone. Use the public BASS 2.2 headers for its exports.

The file is suitable for loading into Ghidra, IDA, radare2, or a decompiler. It
is not a guaranteed runnable replacement executable: relocations are missing and
the game still expects Enigma Virtual Box to serve its virtual files.

## Reproducing

The source image was dumped while the game was running under Wine with a minimal
`properties/resources.xml` in the working directory. The dump was then cleaned:

```sh
./enigma-unpack dump <pid> --target /path/to/AreYouFw.exe --out ./dump
./enigma-unpack static ./dump/AreYouFw_unpacked_00400000.dumped.exe \
  --out ./artifacts/game.static.exe
```

The virtual modules were dumped by base address:

```sh
./enigma-unpack dump <pid> --base 0x0c700000 --out ./dump-bass
./enigma-unpack dump <pid> --base 0x10000000 --out ./dump-gdi42
```
