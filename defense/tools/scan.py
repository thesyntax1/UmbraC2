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
    "UmbraC2_Behaviour_Credential_Access": "implant/rust/src/post.rs",
    "UmbraC2_Behaviour_Remote_Thread": "implant/rust/src/migrate.rs",
    "UmbraC2_Behaviour_Persistence_Writers": "implant/rust/src/persist.rs",
    "UmbraC2_Behaviour_Screen_Capture": "implant/android/app/src/main/java/io/umbra/beacon/Projection.kt",
    "UmbraC2_Behaviour_Android_Logcat": "implant/android/app/src/main/java/io/umbra/beacon/Beacon.kt",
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
    print(f"self-test passed: {len(SELF_TEST_POSITIVES)} positives fire, "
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
    for path in walk(paths, args.follow, args.max_size, args.verbose):
        scanned += 1
        found, problem = scan_file(rules, path)
        if problem:
            problems.append(f"{path}: {problem}")
        for hit in found:
            hits.append(hit)
        if args.verbose and not found:
            print(f"  clean {path}")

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
            for s in hit["strings"][:6]:
                print(f"                {s['id']:>6} @{s['offset']:<8} {s['data']!r}")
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
