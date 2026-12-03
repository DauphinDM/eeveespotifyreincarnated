#!/usr/bin/env python3
"""Disable duplicate LC_LOAD_*_DYLIB commands in a Mach-O binary.

cyan injects a dylib even when the input already has a load command for it,
leaving duplicate linked dylibs. Newer dyld versions refuse those. Marking the
later duplicates as an unknown command is enough: dyld skips unknown commands
and the load-command table does not need to be rebuilt.
"""

import struct
import sys
from pathlib import Path

DYLIB_CMDS = {
    0xC,        # LC_LOAD_DYLIB
    0x18,       # LC_LOAD_WEAK_DYLIB
    0x80000018, # LC_LOAD_WEAK_DYLIB (old)
    0x8000001F, # LC_REEXPORT_DYLIB
    0x80000023, # LC_LOAD_UPWARD_DYLIB
    0x20,       # LC_LAZY_LOAD_DYLIB
}
UNKNOWN_CMD = 0x114515

FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM = 0xCEFAEDFE
MH_CIGAM_64 = 0xCFFAEDFE


def dedupe_slice(data: bytearray, base: int) -> int:
    magic = struct.unpack_from("<I", data, base)[0]
    if magic in (MH_MAGIC, MH_MAGIC_64):
        ncmds = struct.unpack_from("<I", data, base + 16)[0]
        header = 28 if magic == MH_MAGIC else 32
    elif magic in (MH_CIGAM, MH_CIGAM_64):
        ncmds = struct.unpack_from(">I", data, base + 16)[0]
        header = 28 if magic == MH_CIGAM else 32
    else:
        return 0

    seen = set()
    removed = 0
    cursor = base + header
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, cursor)
        if size < 8:
            break
        if cmd in DYLIB_CMDS:
            name_offset = struct.unpack_from("<I", data, cursor + 8)[0]
            end = data.index(b"\0", cursor + name_offset, cursor + size)
            path = data[cursor + name_offset:end].decode("utf-8", "surrogateescape")
            if path in seen:
                struct.pack_into("<I", data, cursor, UNKNOWN_CMD)
                removed += 1
            else:
                seen.add(path)
        cursor += size
    return removed


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} <Mach-O>")
    path = Path(sys.argv[1])
    data = bytearray(path.read_bytes())
    magic = struct.unpack_from(">I", data, 0)[0]
    removed = 0
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        nfat = struct.unpack_from(">I", data, 4)[0]
        is64 = magic == FAT_MAGIC_64
        for index in range(nfat):
            offset = 8 + index * (32 if is64 else 20)
            if is64:
                _, _, slice_offset, _, _, _ = struct.unpack_from(">IIQQII", data, offset)
            else:
                _, _, slice_offset, _, _ = struct.unpack_from(">IIIII", data, offset)
            removed += dedupe_slice(data, slice_offset)
    else:
        removed = dedupe_slice(data, 0)

    if removed:
        path.write_bytes(data)
        print(f"deduped {removed} duplicate dylib command(s) in {path}")
    else:
        print(f"no duplicate dylib commands in {path}")


if __name__ == "__main__":
    main()
