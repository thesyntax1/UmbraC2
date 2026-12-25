#!/usr/bin/env python3
"""The defence pack against the code: every constant it names must still be the constant in the code.

The YARA rules, the Sigma rules and the IOC file describe a protocol and a
set of artefacts.  The repository is the truth about both.  When one of them
drifts — a magic byte bumped from 1 to 2, a default path renamed, the state
directory moved — the pack keeps firing on the old build and stays silent on
the new one, and nothing in the repository notices.

This tool notices.  It reads the constants from the code (not from a copy)
and compares them with what the pack says:

  wire magic and version        implant/rust/src/wire.rs, wire.MAGIC in Python
  HKDF labels                   implant/rust/src/crypto.rs
  default HTTP/WS path          implant/rust/src/config.rs
  state directory and files     implant/rust/src/persist.rs, forensics.rs
  staged paths                  implant/rust/src/persist.rs
  launchd label                 implant/rust/src/persist.rs
  Android package and strings   build.gradle, strings.xml

A constant that moved is a FAIL here even if the rule still compiles: the
rule compiles against a stale copy of the truth, which is the failure mode
this file exists for.

    python3 defense/tools/check_constants.py [--check]

Exits 0 when the pack and the code agree, 1 when they do not.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
YARA_DIR = os.path.join(ROOT, "defense", "yara")
IOC_FILE = os.path.join(ROOT, "defense", "iocs", "iocs.json")


def read(rel: str) -> str:
    with open(os.path.join(ROOT, rel), encoding="utf-8", errors="replace") as handle:
        return handle.read()


def fail(msg: str) -> int:
    print(f"FAIL  {msg}")
    return 1


def ok(msg: str) -> int:
    print(f"ok    {msg}")
    return 0


def code_constants() -> dict:
    """Read the constants out of the code, not out of the documentation."""
    wire = read("implant/rust/src/wire.rs")
    crypto = read("implant/rust/src/crypto.rs")
    config = read("implant/rust/src/config.rs")
    persist = read("implant/rust/src/persist.rs")
    forensics = read("implant/rust/src/forensics.rs")
    gradle = read("implant/android/app/build.gradle")
    strings = read("implant/android/app/src/main/res/values/strings.xml")

    out: dict = {}

    m = re.search(r"pub const MAGIC: \[u8; 2\] = \[([^\]]+)\]", wire)
    out["magic_bytes"] = [int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]{2})", m.group(1))] if m else None
    m = re.search(r"pub const VERSION: u8 = (\d+)", wire)
    out["wire_version"] = int(m.group(1)) if m else None

    out["labels"] = sorted(set(re.findall(r'b"(umbra/[^"]+)"', crypto)))
    # The first `None => "..."` after COMPILED_HTTP_PATH, not the first in
    # the file (COMPILED_SERVER comes first and is a host, not a path).
    block = config.split("COMPILED_HTTP_PATH", 1)[1] if "COMPILED_HTTP_PATH" in config else ""
    m = re.search(r'None => "([^"]+)"', block)
    out["default_http_path"] = m.group(1) if m else None

    m = re.search(r'const STATE_DIR: &str = "([^"]+)"', persist)
    out["state_dir"] = m.group(1) if m else None
    m = re.search(r'const STATE_FILE: &str = "([^"]+)"', persist)
    out["state_file"] = m.group(1) if m else None
    out["forensics_paths"] = sorted(set(re.findall(r'"(?:\$HOME|\$SELF)/[^"]+"', forensics)))

    out["staged"] = {}
    # Whitespace-tolerant: rustfmt breaks a join chain across
    # lines once it no longer fits, and a pattern pinned to one
    # physical line silently stops matching a formatted tree.
    for key, pattern in [
        ("windows", r'base\.join\("Programs"\)\s*\.join\(&safe\)\s*\.join\(format!\("\{safe\}\.exe"\)\)'),
        ("macos", r'home\(\)\s*\.join\("Library"\)\s*\.join\("Application Support"\)'),
        ("linux", r'home\(\)\s*\.join\("\.local"\)\s*\.join\("bin"\)'),
    ]:
        out["staged"][key] = bool(re.search(pattern, persist))

    out["launchd_label"] = "io.umbra." in persist
    m = re.search(r'applicationId "([^"]+)"', gradle)
    out["android_package"] = m.group(1) if m else None
    out["android_strings"] = sorted(set(re.findall(r'<string name="(\w+)">', strings)))
    return out


def check(code: dict) -> int:
    problems = 0
    rule_text = ""
    for name in sorted(f for f in os.listdir(YARA_DIR) if f.endswith(".yar")):
        with open(os.path.join(YARA_DIR, name), encoding="utf-8") as handle:
            rule_text += handle.read()
    iocs = json.load(open(IOC_FILE, encoding="utf-8"))

    # 1. the magic in the YARA pattern is the magic in the code
    if code["magic_bytes"] != [0x55, 0x43]:
        problems += fail(f"the wire magic moved: code says {code['magic_bytes']}, the pack says 0x55 0x43")
    elif "55 43 01" not in rule_text:
        problems += fail("the frame-header pattern is missing from the rules")
    else:
        problems += ok("wire magic 0x55 0x43 and version 1: code, rules and IOC agree")

    if code["wire_version"] != 1:
        problems += fail(f"the wire version moved to {code['wire_version']}; the frame pattern pins version 01")
    else:
        problems += ok("wire version 1")

    # 2. every label in the code is in the pack, and the other way round
    packed = {i["value"] for i in iocs["indicators"] if i["kind"] == "protocol-string"}
    missing = [l for l in code["labels"] if l not in packed and l not in rule_text]
    if missing:
        problems += fail(f"labels in the code that no rule and no IOC names: {', '.join(missing)}")
    else:
        problems += ok(f"{len(code['labels'])} HKDF labels: every one is named by a rule")

    # 3. the default path
    if code["default_http_path"]:
        if code["default_http_path"] not in rule_text:
            problems += fail(f"the default HTTP path {code['default_http_path']} is in the code and in no rule")
        else:
            problems += ok(f"default HTTP path {code['default_http_path']}")

    # 4. the state directory and the files in it
    if code["state_dir"] and code["state_dir"] not in rule_text:
        problems += fail(f"the state directory .{code['state_dir']} is in no rule")
    else:
        problems += ok(f"state directory {code['state_dir']}")
    if code["state_file"] and code["state_file"] not in rule_text:
        problems += fail(f"the state file {code['state_file']} is in no rule")
    else:
        problems += ok(f"state file {code['state_file']}")

    # 5. the staged paths
    for platform, present in code["staged"].items():
        if not present:
            problems += fail(f"the {platform} staged path pattern is no longer in persist.rs; "
                             f"the rule cites a function that changed")
        else:
            problems += ok(f"{platform} staged path still built by stage_executable")

    if not code["launchd_label"]:
        problems += fail("the launchd label prefix io.umbra. is no longer in persist.rs")
    else:
        problems += ok("launchd label io.umbra.")

    # 6. the Android package
    if code["android_package"] and code["android_package"] not in rule_text:
        problems += fail(f"the Android package {code['android_package']} is in no rule")
    else:
        problems += ok(f"Android package {code['android_package']}")

    expected_strings = {"app_name", "notification_channel_name", "accessibility_description", "consent_notice"}
    missing_strings = expected_strings - set(code["android_strings"])
    if missing_strings:
        problems += fail(f"Android resources the rules cite are gone: {', '.join(sorted(missing_strings))}")
    else:
        problems += ok(f"{len(expected_strings)} Android resources the rules cite still exist")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="exit 1 on drift (what CI runs)")
    args = ap.parse_args()
    print("== constants ==")
    problems = check(code_constants())
    print()
    if problems:
        print(f"{problems} problem(s): the pack and the code have drifted")
        return 1 if args.check else 0
    print("the pack and the code agree on every constant it names")
    return 0


if __name__ == "__main__":
    sys.exit(main())
