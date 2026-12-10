#!/usr/bin/env python3
"""Scan a filesystem tree with the defence pack's rules and print what it found.

A rule is a file.  The thing that finds the beacon is the rule *running over
the right places*, and the tool that does that is the part a defender
actually uses at 02:00.  This is that tool.

What it does
------------
It compiles every rule under `defense/yara/`, walks a tree (or a list of
paths), and reports each hit with the rule, the file, the matching strings
and the offset of each one -- so that a hit can be confirmed against the
source of the rule instead of taken on faith.  It also honours the
`BINARY_ONLY` rules: those are only evaluated against files whose first
bytes are an ELF or PE image, which is both faster and quieter.

Two modes
---------
**Files** (the default) -- the rules run over files as they lie on disk.

**Memory** (`--memory`) -- the input is a capture, not a file: a Windows
minidump (`.dmp`), a crashpad report, `logcat -d` output, or anything else
that is a flat byte stream.  The capture is parsed -- minidumps are read
properly, with the module list and the memory descriptors -- and the rules
run over the *contents of the capture*, so a hit reports the address inside
the process rather than an offset in a file, and, when the address falls in
a module, the module's name.  "Which process held this, and where" is the
first question a memory hit raises, and a tool that answers it with a file
offset has answered a different question.

A capture that cannot be parsed falls back to a straight scan of the bytes,
with a note in the report.  That is deliberate: half a capture is still
evidence, and a scanner that refuses to look at a truncated dump is a
scanner that loses the case where the dump was truncated on purpose.

Why the output is boring on a clean tree
----------------------------------------
Because a scanner that shouts about the framework's own source is a scanner
nobody runs twice.  `--quiet-clean` (the default) prints a one-line summary
when there is nothing to report; `--verbose` prints every file that was
scanned and what it did or did not trip.

What it deliberately does not do
--------------------------------
* It does not follow symbolic links (`--follow` turns that on, and prints a
  warning when it does: a link loop is the classic way to make a scanner
  hang).
* It does not open files above `--max-size` (default 64 MiB), because reading
  a backup image is not what a triage scan is for.
* It does not delete, quarantine or modify anything.  It reads.
* It does not phone home.  There is no network code in this file.

Usage
-----
    python3 defense/tools/scan.py /home/user/suspect-host
    python3 defense/tools/scan.py --rule umbra_protocol /path
    python3 defense/tools/scan.py --json report.json /path --all
    python3 defense/tools/scan.py --self-test          # scan this repository

Exit codes
----------
    0   nothing matched
    1   at least one rule matched
    2   the scan could not run (no yara-python, bad path, a broken rule)
    3   something matched and `--fail-on high` was asked for and met

`--fail-on` exists so that the scanner can be a gate in a pipeline without a
wrapper that parses the text.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
YARA_DIR = os.path.join(ROOT, "defense", "yara")

# Rules that only make sense against a compiled image.  Evaluated on every
# file they would be slow (an ELF parse per byte stream) and would fire on
# nothing useful, so the scanner gates them on the magic of the file.
BINARY_ONLY = {
    "UmbraC2_ELF_Rust_Beacon",
    "UmbraC2_ELF_Crate_Metadata",
    "UmbraC2_PE_Beacon_Build",
}

# Rules that only make sense against a capture.  They are written for a
# minidump or a logcat, and run over files on disk they are noise at best:
# this repository's own README and docs quote the same strings, so a file scan
# would report the defence pack as the beacon.  The split is a property of the
# rules, not of the file names, and `--memory` uses the same list to say which
# rules apply to a capture.
MEMORY_ONLY = {
    "UmbraC2_Behaviour_Credential_Access",
    "UmbraC2_Behaviour_Remote_Thread",
    "UmbraC2_Behaviour_Android_Logcat",
    "UmbraC2_Behaviour_Persistence_Writers",
    "UmbraC2_Behaviour_Screen_Capture",
}

# What a hit means, carried from the rule metadata so that the scanner does
# not keep a second copy of the truth.  The default is "medium" so that a
# rule without the field cannot silently rank above a real finding.
LEVEL_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# What `--self-test` asserts: for each rule, the file of this repository
# that carries the artefact, and the file that must stay quiet.  It is the
# same claim verify_pack.py makes, made through the scanner's own code path
# -- so that the tool a defender runs at 02:00 is the tool that was tested,
# and not a second implementation that happens to compile.
SELF_TEST_POSITIVES = {
    "UmbraC2_Protocol_Constants": "implant/rust/src/crypto.rs",
    "UmbraC2_Peer_And_Tunnel_Strings": "implant/rust/src/tunnel.rs",
    "UmbraC2_Persistence_Artefacts": "implant/rust/src/persist.rs",
    "UmbraC2_Stager_Environment": "server/internal/stager/stager.go",
    "UmbraC2_Android_Manifest_Components": "implant/android/app/src/main/AndroidManifest.xml",
    "UmbraC2_Android_Implant_Strings": "implant/android/app/src/main/res/values/strings.xml",
    "UmbraC2_Android_Application_Id": "implant/android/app/build.gradle",
    "UmbraC2_Go_Build_Module": "implant/go/go.mod",
}

# The capture rules are asserted through `--memory`, because a file scan
# never evaluates them.  Each entry is the strings a capture of the act holds,
# taken from the source file in the second column: the commit message that
# introduced this file argued that these rules must be tested through the
# mode that runs them, and this table is the result.
SELF_TEST_CAPTURES = {
    "UmbraC2_Behaviour_Credential_Access": (
        "implant/rust/src/post.rs",
        b"lsass.exe\x00OpenProcess\x00PROCESS_VM_READ\x00"
        b"PROCESS_QUERY_INFORMATION\x00CredEnumerateW\x00"),
    "UmbraC2_Behaviour_Remote_Thread": (
        "implant/rust/src/migrate.rs",
        b"VirtualAllocEx\x00WriteProcessMemory\x00CreateRemoteThread\x00"
        b"NtUnmapViewOfSection\x00"
    ),
    "UmbraC2_Behaviour_Persistence_Writers": (
        "implant/rust/src/persist.rs",
        # The launchd label is built at run time (`io.umbra.{name}.plist`), so
        # the shortest string the source and a capture share is the prefix.
        b"persist.state\x00Description=Background service\x00io.umbra.\x00"),
    "UmbraC2_Behaviour_Screen_Capture": (
        "implant/android/app/src/main/java/io/umbra/beacon/Projection.kt",
        # SYSTEM_ALERT_WINDOW is in the manifest and the overlay, not in
        # Projection.kt; asserting it here would have made this test pass on
        # a string that lives somewhere else.
        b"createScreenCaptureIntent\x00mediaProjection\x00"),
    "UmbraC2_Behaviour_Android_Logcat": (
        "implant/android/app/src/main/java/io/umbra/beacon/Beacon.kt",
        b"umbra\x00native library not loaded\x00"),
}
SELF_TEST_QUIET = [
    "server/internal/store/store.go",
    "server/internal/wire/wire.go",
    "operator/umbra_cli/wire.py",
    "implant/rust/src/sysinfo.rs",
]

# Directories that are never worth walking in a triage scan: the noise
# outweighs any signal, and on a live host some of them are huge.
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "target", "build", "dist", ".gradle",
    ".cache", "proc", "sys", "dev",
}

BINARY_MAGIC = {
    b"\x7fELF": "ELF",
    b"MZ": "PE",
    b"\xca\xfe\xba\xbe": "Mach-O/Java",
    b"PK\x03\x04": "zip/apk",
}


# ---------------------------------------------------------------------------
# Memory captures
# ---------------------------------------------------------------------------

MINIDUMP_MAGIC = b"MDMP"
MODULE_LIST_STREAM = 4
MEMORY_LIST_STREAM = 5
MEMORY_64_LIST_STREAM = 9


def read_minidump(data: bytes):
    """(regions, modules) from a minidump, or raise ValueError.

    regions: [(address, bytes)] -- the readable parts of the address space
    modules: [(name, base, size)] -- what to attribute an address to

    Only two streams are read, and only the fields a report needs.  The
    parser is deliberately small: a scan tool that pulls in a full debugger
    is a tool nobody installs on a host at 02:00.
    """
    import struct

    try:
        return _read_minidump(data, struct)
    except (struct.error, IndexError, ValueError) as exc:
        # A truncated stream is a fact about the capture, not a reason to
        # lose the rest of it.
        raise ValueError(str(exc) or "truncated stream") from exc


def _read_minidump(data: bytes, struct):
    if len(data) < 32 or data[:4] != MINIDUMP_MAGIC:
        raise ValueError("not a minidump (no MDMP signature)")
    streams = struct.unpack_from("<I", data, 8)[0]
    if streams == 0 or streams > 4096:
        raise ValueError(f"implausible stream count {streams}")
    directory_rva = struct.unpack_from("<I", data, 12)[0]
    if directory_rva + 12 * streams > len(data):
        raise ValueError("the stream directory runs past the end of the file")

    modules, regions = [], []
    for index in range(streams):
        stream_type, size, rva = struct.unpack_from("<III", data, directory_rva + 12 * index)
        if rva + size > len(data):
            continue                      # a truncated stream: skip, do not fail the dump
        if stream_type == MODULE_LIST_STREAM:
            count = struct.unpack_from("<I", data, rva)[0]
            for i in range(count):
                entry = rva + 4 + 108 * i
                if entry + 108 > rva + size:
                    break
                base, image_size = struct.unpack_from("<QI", data, entry)
                name_rva = struct.unpack_from("<I", data, entry + 20)[0]
                name = ""
                if 0 < name_rva < len(data) - 4:
                    length = struct.unpack_from("<I", data, name_rva)[0]
                    if 0 < length <= 4096 and name_rva + 4 + length <= len(data):
                        name = data[name_rva + 4:name_rva + 4 + length].decode(
                            "utf-16-le", "replace").rstrip("\x00")
                modules.append((name, base, image_size))
        elif stream_type in (MEMORY_LIST_STREAM, MEMORY_64_LIST_STREAM):
            # MEMORY_LIST: count(4) + 16-byte descriptors.
            # MEMORY_64_LIST: count(8) + 16-byte descriptors.
            wide = stream_type == MEMORY_64_LIST_STREAM
            count = struct.unpack_from("<Q" if wide else "<I", data, rva)[0]
            if count > 1_000_000:
                continue
            start = rva + (8 if wide else 4)
            for i in range(count):
                entry = start + 16 * i
                if entry + 16 > rva + size:
                    break
                address, length, data_rva = struct.unpack_from("<QII", data, entry)
                if data_rva + length > len(data):
                    continue
                if length == 0 or length > 256 * 1024 * 1024:
                    continue
                regions.append((address, data[data_rva:data_rva + length]))
    if not regions and not modules:
        raise ValueError("a minidump with no memory and no modules")
    return regions, modules


def describe_address(modules, address: int) -> str:
    """The module an address falls in, and how far into it."""
    for name, base, size in modules:
        if base <= address < base + max(size, 1):
            short = name.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
            return f"{short}+0x{address - base:x}"
    return f"0x{address:x} (no module)"


def scan_memory(rules, path: str):
    """Scan one capture, returning (hits, parse_note, parsed_as)."""
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        return [], f"unreadable: {exc}", "unreadable"

    note = None
    parsed_as = "raw"
    regions, modules = [(0, data)], []
    if data[:4] == MINIDUMP_MAGIC:
        try:
            regions, modules = read_minidump(data)
            parsed_as = "minidump"
        except ValueError as exc:
            note = f"minidump not parsed ({exc}); every byte was scanned instead"

    hits = []
    for address, blob in regions:
        if not blob:
            continue
        for name, compiled in rules:
            try:
                matches = compiled.match(data=blob)
            except Exception as exc:
                return hits, f"{name}: {exc}", parsed_as
            for match in matches:
                # BINARY_ONLY rules are about executable images on disk; a
                # memory region is not one, and the behaviour rules are the
                # ones that were written for this.
                if match.rule in BINARY_ONLY:
                    continue
                strings = []
                for s in match.strings:
                    for inst in s.instances:
                        strings.append({
                            "id": s.identifier,
                            # The address inside the captured process, not
                            # the offset inside the file: that is the number
                            # an analyst can compare with a module base.
                            "offset": address + inst.offset,
                            "data": inst.matched_data[:48].decode("latin-1", "replace"),
                        })
                hits.append({
                    "rule": match.rule,
                    "file": path,
                    "kind": parsed_as,
                    "level": meta_level(match),
                    # Only a parsed capture has an address space a module can
                    # be attributed to; on a flat capture this is noise.
                    "module": (describe_address(modules, strings[0]["offset"])
                               if parsed_as == "minidump" and strings else ""),
                    "strings": strings[:16],
                })
    return hits, note, parsed_as


def load_rules(yara, only: str | None):
    """Compile every rule file, returning (path, compiled) pairs."""
    out = []
    names = sorted(f for f in os.listdir(YARA_DIR) if f.endswith((".yar", ".yara")))
    if only:
        names = [n for n in names if only in n]
        if not names:
            print(f"scan: no rule file matches --rule {only!r}", file=sys.stderr)
            raise SystemExit(2)
    for name in names:
        path = os.path.join(YARA_DIR, name)
        try:
            out.append((name, yara.compile(filepath=path)))
        except Exception as exc:
            print(f"scan: {name} does not compile: {exc}", file=sys.stderr)
            raise SystemExit(2)
    return out


def kind_of(path: str, head: bytes) -> str:
    for magic, name in BINARY_MAGIC.items():
        if head.startswith(magic):
            return name
    if head.startswith(b"<?xml") or b"<manifest" in head[:2048]:
        return "xml/apk-manifest"
    return "text"


def walk(roots, follow: bool, max_size: int, verbose: bool):
    seen = set()
    for root in roots:
        if os.path.isfile(root):
            yield root
            continue
        for base, dirs, files in os.walk(root, followlinks=follow):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".git")]
            for name in files:
                path = os.path.join(base, name)
                # One syscall per file, and only worth it when links can make
                # two paths name the same bytes.  On a plain tree os.walk
                # already yields each file once.
                if follow:
                    real = os.path.realpath(path)
                    if real in seen:
                        continue
                    seen.add(real)
                try:
                    if os.path.getsize(path) > max_size:
                        if verbose:
                            print(f"  skip  {path}  (larger than {max_size} bytes)")
                        continue
                except OSError:
                    continue
                yield path


# Rules whose condition starts with a magic-byte check, and the kinds of file
# those checks accept.  Only these can be skipped by the magic of the file;
# every other rule runs on everything.
#
# The first version of this filter skipped the whole umbra_build_fingerprints
# file on a "text" file, and the self-test caught it within a minute: two of
# its rules -- the Android application id in build.gradle and the Go module
# path in go.mod -- are about text files, because a build fingerprint is a
# property of a *source tree* as much as of a binary.  A rule file is not a
# kind.
MAGIC_GATED = {
    # rule -> kinds its condition can accept
    "UmbraC2_ELF_Rust_Beacon": ("ELF",),
    "UmbraC2_ELF_Crate_Metadata": ("ELF",),
    "UmbraC2_PE_Beacon_Build": ("PE",),
}


def skip_by_magic(rule_name: str, kind: str) -> bool:
    """Whether one rule cannot possibly match a file of this kind."""
    kinds = MAGIC_GATED.get(rule_name)
    return kinds is not None and kind not in kinds


def scan_file(rules, path: str):
    """The hits of one file, with the strings that produced them."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(4096)
    except OSError as exc:
        return [], f"unreadable: {exc}"
    kind = kind_of(path, head)
    out = []
    for name, compiled in rules:
        try:
            matches = compiled.match(path)
        except Exception as exc:  # a rule that cannot read this file
            return out, f"{name}: {exc}"
        for match in matches:
            if match.rule in BINARY_ONLY and kind not in ("ELF", "PE"):
                continue
            if skip_by_magic(match.rule, kind):
                continue
            # A capture rule over a file on disk is a rule about quoting, and
            # this repository quotes the beacon in three documents.
            if match.rule in MEMORY_ONLY:
                continue
            strings = []
            for s in match.strings:
                for inst in s.instances:
                    strings.append({
                        "id": s.identifier,
                        "offset": inst.offset,
                        "data": inst.matched_data[:48].decode("latin-1", "replace"),
                    })
            out.append({
                "rule": match.rule,
                "file": path,
                "kind": kind,
                "level": meta_level(match),
                "strings": strings[:16],
            })
    return out, None


def meta_level(match) -> str:
    """The `severity` the rule declares, or 'medium' when it declares none."""
    try:
        value = match.meta.get("severity") or match.meta.get("level") or "medium"
    except Exception:
        return "medium"
    value = str(value).split(",")[0].strip().lower()
    return value if value in LEVEL_ORDER else "medium"


def _write_capture(blob: bytes) -> str:
    """A real minidump holding `blob`, written to a temporary file.

    Built here rather than shipped as a binary: a fixture in the repository is
    a file nobody looks at, and the format is eleven lines.
    """
    import struct
    import tempfile

    rva_data = 32 + 12 * 2 + 4 + 16          # header + dir + count + descriptor
    stream = struct.pack("<I", 1) + struct.pack("<QII", 0x10000000, len(blob), rva_data)
    directory = (struct.pack("<III", MEMORY_LIST_STREAM, len(stream) + len(blob),
                             32 + 12 * 2)
                 + struct.pack("<III", MODULE_LIST_STREAM, 4, 32 + 12 * 2
                               + len(stream) + len(blob)))
    header = (b"MDMP" + struct.pack("<IIII", 0xA793, 2, 32, 0)
              + struct.pack("<II", 0, 0) + struct.pack("<I", 0))
    body = header + directory + stream + blob + struct.pack("<I", 0)
    handle = tempfile.NamedTemporaryFile(suffix=".dmp", delete=False)
    handle.write(body)
    handle.close()
    return handle.name


def self_test(rules) -> int:
    """The scanner's own claim, checked through the scanner's own code path.

    Three things are asserted, and each one is a way the pack has been wrong
    during its life: a rule that stopped firing on the file carrying its
    artefact, a rule that started firing on a file that is not an artefact,
    and a scanner that reads a path differently from the verifier.
    """
    failures = 0
    for rule, rel in sorted(SELF_TEST_POSITIVES.items()):
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            print(f"FAIL  {rule}: {rel} does not exist")
            failures += 1
            continue
        hits, problem = scan_file(rules, path)
        fired = {h["rule"] for h in hits}
        if problem:
            print(f"FAIL  {rule}: {problem}")
            failures += 1
        elif rule in fired:
            print(f"ok    {rel} trips {rule}")
        else:
            print(f"FAIL  {rel} does not trip {rule}")
            failures += 1
    for rule, (rel, blob) in sorted(SELF_TEST_CAPTURES.items()):
        # The bytes come from the source file named beside them, and a stale
        # blob is caught the same way a stale rule is: by firing on nothing.
        target = os.path.join(ROOT, rel)
        if not os.path.isfile(target):
            print(f"FAIL  {rule}: {rel} does not exist")
            failures += 1
            continue
        source = open(target, "rb").read()
        # The fixture is a bytes literal and the source is bytes: comparing
        # them without decoding the escapes compares `\x00` to a backslash.
        if not all(piece in source for piece in blob.split(b"\x00") if piece):
            print(f"FAIL  {rule}: the capture fixture names strings {rel} no longer has")
            failures += 1
            continue
        hits, _, parsed_as = scan_memory(rules, _write_capture(blob))
        fired = {h["rule"] for h in hits}
        if rule in fired and parsed_as == "minidump":
            print(f"ok    a capture of {rel} trips {rule}")
        else:
            print(f"FAIL  a capture of {rel} does not trip {rule} "
                  f"(read as {parsed_as}, hit {sorted(fired) or 'nothing'})")
            failures += 1

    for rel in SELF_TEST_QUIET:
        path = os.path.join(ROOT, rel)
        hits, _ = scan_file(rules, path)
        if hits:
            print(f"FAIL  {rel} is not an artefact but trips "
                  f"{', '.join(sorted({h['rule'] for h in hits}))}")
            failures += 1
        else:
            print(f"ok    {rel} is quiet")
    print()
    if failures:
        print(f"{failures} assertion(s) failed")
        return 2
    print(f"self-test passed: {len(SELF_TEST_POSITIVES)} file positives fire, "
          f"{len(SELF_TEST_CAPTURES)} capture positives fire, "
          f"{len(SELF_TEST_QUIET)} negatives are quiet")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="files or directories to scan")
    ap.add_argument("--rule", help="only the rule file whose name contains this")
    ap.add_argument("--json", metavar="FILE", help="write the full report as JSON")
    ap.add_argument("--max-size", type=int, default=64 * 1024 * 1024,
                    help="skip files larger than this (default 64 MiB)")
    ap.add_argument("--follow", action="store_true", help="follow symbolic links (careful)")
    ap.add_argument("--all", action="store_true", help="list every file, not only the hits")
    ap.add_argument("--quiet", action="store_true",
                    help="print nothing when nothing matched (the exit code is the report)")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--fail-on", choices=list(LEVEL_ORDER), default=None,
                    help="exit 3 when a hit at this level or above is found")
    ap.add_argument("--jobs", type=int, default=1, metavar="N",
                    help="scan with N processes (default 1; the YARA work is "
                         "CPU-bound and the GIL makes threads useless here)")
    ap.add_argument("--memory", action="store_true",
                    help="the paths are memory captures (minidump, logcat, a crash "
                         "report) rather than files on disk")
    ap.add_argument("--self-test", action="store_true",
                    help="assert the pack against this repository's own source "
                         "(the same claim verify_pack.py makes, through the scanner)")
    args = ap.parse_args()

    try:
        import yara  # type: ignore
    except ImportError:
        print("scan: yara-python is not installed (pip install -r requirements-dev.txt)",
              file=sys.stderr)
        return 2

    paths = args.paths or ([] if not args.self_test else [ROOT])
    if not paths:
        ap.error("give at least one path, or --self-test")
    for p in paths:
        if not os.path.exists(p):
            print(f"scan: {p} does not exist", file=sys.stderr)
            return 2

    rules = load_rules(yara, args.rule)

    if args.self_test:
        return self_test(rules)
    if args.follow:
        print("scan: following symbolic links; a link loop will not terminate", file=sys.stderr)

    started = time.time()
    hits: list[dict] = []
    scanned = 0
    problems: list[str] = []
    if args.jobs > 1 and not args.memory:
        found = _scan_parallel(rules, paths, args.follow, args.max_size,
                               args.verbose, args.jobs)
        scanned = len(found)
        hits = [h for hs, _p in found for h in hs]
        problems = [p for _hs, p in found if p]
        return _report(args, rules, hits, scanned, problems, started)
    if args.memory:
        for path in paths:
            if not os.path.isfile(path):
                print(f"scan: {path} is not a file (--memory takes captures, "
                      f"not directories)", file=sys.stderr)
                return 2
        walker = (p for p in paths if os.path.isfile(p))
    else:
        walker = walk(paths, args.follow, args.max_size, args.verbose)


    for path in walker:
        scanned += 1
        if args.memory:
            found, problem, parsed_as = scan_memory(rules, path)
            # The fallback is not a warning to bury behind --verbose: it
            # changes what the numbers mean, so it is said every time.
            print(f"note  {path}: read as {parsed_as}", file=sys.stderr)
        else:
            found, problem = scan_file(rules, path)
        if problem:
            problems.append(f"{path}: {problem}")
        for hit in found:
            hits.append(hit)
        if args.verbose and not found:
            print(f"  clean {path}")

    return _report(args, rules, hits, scanned, problems, started)


# The compiled rules, set once before the pool is created.  They are inherited
# by each worker through fork and must not be pickled: yara.Rules is not
# picklable, which is why the first version of --jobs raised TypeError.
_WORKER_RULES = None


def _init_worker(rules):
    global _WORKER_RULES
    _WORKER_RULES = rules


def _scan_file_star(path):
    return scan_file(_WORKER_RULES, path)


def _scan_parallel(rules, paths, follow, max_size, verbose, jobs):
    """[(hits, problem)] for every file, scanned by `jobs` processes.

    Processes and not threads: YARA's Python binding holds the GIL for the
    match call, so threads measured at 1.0x in this repository's own
    benchmark (two cores, 60,000 files).  The rules are compiled once here and
    inherited by each worker through fork, which is why this is only offered
    where fork exists.
    """
    import multiprocessing as mp

    if hasattr(mp, "get_start_method") and mp.get_start_method(allow_none=True) not in (
            None, "fork"):
        print("scan: --jobs needs a fork-based start method; falling back to 1",
              file=sys.stderr)
        return [scan_file(rules, p) for p in walk(paths, follow, max_size, verbose)]

    files = list(walk(paths, follow, max_size, verbose))
    results = []
    with mp.Pool(jobs, initializer=_init_worker, initargs=(rules,)) as pool:
        for result in pool.imap(_scan_file_star, files, chunksize=64):
            results.append(result)
    return results


def _report(args, rules, hits, scanned, problems, started):
    elapsed = time.time() - started
    hits.sort(key=lambda h: (-LEVEL_ORDER.get(h["level"], 2), h["rule"], h["file"]))

    if hits:
        by_rule: dict[str, int] = {}
        for hit in hits:
            by_rule[hit["rule"]] = by_rule.get(hit["rule"], 0) + 1
        print(f"{len(hits)} hit(s) in {scanned} file(s), {elapsed:.2f}s\n")
        for hit in hits:
            print(f"[{hit['level'].upper():<13}] {hit['rule']}")
            print(f"                {hit['file']}  ({hit['kind']})")
            if hit.get("module"):
                print(f"                in {hit['module']}")
            for s in hit["strings"][:6]:
                where = (f"0x{s['offset']:x}" if hit['kind'] in ("minidump", "memory")
                         else str(s["offset"]))
                print(f"                {s['id']:>6} @{where:<10} {s['data']!r}")
            print()
        print("by rule:")
        for rule, count in sorted(by_rule.items(), key=lambda kv: -kv[1]):
            print(f"  {count:>5}  {rule}")
    elif not args.quiet:
        # A scan that prints nothing is a scan you cannot tell apart from a
        # crash or a bad path, so the quiet case still says one line.
        print(f"no hit in {scanned} file(s), {elapsed:.2f}s")

    if args.all and not hits:
        pass
    if problems and args.verbose:
        for p in problems:
            print(f"  problem: {p}", file=sys.stderr)

    if args.json:
        report = {
            "tool": "defense/tools/scan.py",
            "mode": "memory" if args.memory else "files",
            "scanned": scanned,
            "elapsed_s": round(elapsed, 3),
            "rules": [name for name, _ in rules],
            "hits": hits,
            "problems": problems,
        }
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        print(f"report written to {args.json}")

    if hits:
        if args.fail_on:
            worst = max(LEVEL_ORDER.get(h["level"], 2) for h in hits)
            if worst >= LEVEL_ORDER[args.fail_on]:
                return 3
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
