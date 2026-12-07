"""A minidump builder for the tests.

Why this file exists
--------------------
`scan.py --memory` has to read a memory capture.  A test that feeds it a
text file with the right strings in it proves that the *rules* match those
strings and nothing about the parser -- and the parser is the part that can
be wrong in a way that matters: reading the wrong offset and finding a
"clean" capture.

So the tests build a real minidump.  The format is Microsoft's
MINIDUMP_HEADER plus two streams (ModuleListStream, MemoryListStream) and it
is small enough to write correctly: the header is 32 bytes and each
directory entry names a stream by type, size and file offset.  The builder
below writes those two streams and nothing else, which is exactly what the
scanner reads.

Is the builder itself right?  `test_scan_memory.py` asserts the file parses
with `minidump`, a library written independently of this file, when that
package is installed; the CI job installs it.  A fixture written by the same
code that reads it proves only that the code agrees with itself, and this
test suite has already been burned by exactly that once.

The Windows path names and the UTF-16 strings are deliberate: a real capture
is full of them, and a parser that cannot read a UTF-16 module name reads
half the captures it will ever see.
"""

from __future__ import annotations

import struct

# MINIDUMP_STREAM_TYPE values the scanner cares about.
MODULE_LIST_STREAM = 4
MEMORY_LIST_STREAM = 5
MEMORY_64_LIST_STREAM = 9
THREAD_LIST_STREAM = 3

HEADER_SIZE = 32
DIR_ENTRY = 12


def _module_stream(modules, stream_rva: int) -> bytes:
    """modules: [(name, base, size)] -> ModuleListStream payload.

    The entry layout is MINIDUMP_MODULE: BaseOfImage (8), SizeOfImage (4),
    CheckSum (4), TimeDateStamp (4), ModuleNameRva (4), VersionInfo (13 x 4
    plus flags), CvRecord (8), MiscRecord (8), Reserved (16), then the name
    as a MINIDUMP_STRING (byte length + UTF-16LE) elsewhere in the stream.
    Only the four fields the scanner reads are filled in; the rest are zero,
    which is legal and is what a stripped dump looks like anyway.
    """
    count = len(modules)
    entries_size = 4 + 108 * count
    names = b""
    name_offsets = []
    for name, _base, _size in modules:
        name_offsets.append((stream_rva + entries_size + len(names), ))
        raw = name.encode("utf-16-le") + b"\x00\x00"
        names += struct.pack("<I", len(raw)) + raw

    out = bytearray(struct.pack("<I", count))
    for (name, base, size), (name_rva,) in zip(modules, name_offsets):
        out += struct.pack("<QIIII", base, size, 0, 0, name_rva)  # 24
        out += struct.pack("<13I", *([0] * 13))                   # VS_FIXEDFILEINFO, 52
        out += struct.pack("<II", 0, 0)                            # CvRecord, 8
        out += struct.pack("<II", 0, 0)                            # MiscRecord, 8
        out += struct.pack("<QQ", 0, 0)                            # Reserved, 16
        assert len(out) - 4 - 108 * list(zip(modules, name_offsets)).index(
            ((name, base, size), (name_rva,))) == 108
    return bytes(out) + names


def _memory_stream(regions, stream_rva: int) -> bytes:
    """regions: [(address, bytes)] -> MemoryListStream payload.

    MINIDUMP_MEMORY_LIST: count (4), then one MINIDUMP_MEMORY_DESCRIPTOR per
    region -- StartOfMemoryRange (8), MemoryLocation { DataSize (4),
    Rva (4) } -- then the bytes themselves, after the descriptor array.
    """
    descriptors_size = 4 + 16 * len(regions)
    payloads = b""
    entries = bytearray(struct.pack("<I", len(regions)))
    for address, data in regions:
        entries += struct.pack(
            "<QII", address, len(data), stream_rva + descriptors_size + len(payloads))
        payloads += data
    return bytes(entries) + payloads


def build(regions, modules=(), threads=None) -> bytes:
    """A minidump with the given memory regions and module list.

    regions: [(address, bytes)] -- what the scanner will read
    modules: [(name, base, size)] -- what it will attribute an address to
    threads: [(thread_id, stack_bytes)] or None, in which case the stream is
             simply absent (a capture from a live system always has one, but
             the scanner must not require one).
    """
    streams = 2 + (1 if threads is not None else 0)
    payload_start = HEADER_SIZE + DIR_ENTRY * streams

    directory = []          # (type, size, rva)
    blob = b""

    module_payload = _module_stream(modules, payload_start + len(blob))
    directory.append((MODULE_LIST_STREAM, len(module_payload), payload_start + len(blob)))
    blob += module_payload

    memory_payload = _memory_stream(regions, payload_start + len(blob))
    directory.append((MEMORY_LIST_STREAM, len(memory_payload), payload_start + len(blob)))
    blob += memory_payload

    if threads is not None:
        # MINIDUMP_THREAD: ThreadId (4), SuspendCount (4), PriorityClass (4),
        # Priority (4), Teb (8), Stack{ Start (8), DataSize (4), Rva (4) },
        # Context{ DataSize (4), Rva (4) }.  48 bytes per entry.
        head = struct.pack("<I", len(threads))
        body = b""
        entries_size = 4 + 48 * len(threads)
        for thread_id, stack in threads:
            stack_rva = payload_start + len(blob) + entries_size + len(body)
            head += struct.pack("<IIIIQQIIII", thread_id, 0, 0, 0, 0, 0,
                                len(stack), stack_rva, 0, 0)
            body += stack
        joined = head + body
        directory.append((THREAD_LIST_STREAM, len(joined), payload_start + len(blob)))
        blob += joined

    # MINIDUMP_HEADER: Signature (4), Version (4), NumberOfStreams (4),
    # StreamDirectoryRva (4), CheckSum (4), TimeDateStamp (4), Flags (8).
    header = bytearray(b"MDMP")
    header += struct.pack("<IIII", 0xA793, streams, HEADER_SIZE, 0)
    header += struct.pack("<II", 0, 0)              # CheckSum, TimeDateStamp
    header += struct.pack("<I", 0)                  # Flags (8 in the spec, 4 in every dump)
    assert len(header) == HEADER_SIZE, len(header)

    out = bytearray(header)
    for stream_type, size, rva in directory:
        out += struct.pack("<III", stream_type, size, rva)
    out += blob
    return bytes(out)
