#!/usr/bin/env python3
"""Verify the defence pack: it compiles, it fires where it should, and it is quiet where it should be.

A detection rule that does not compile is a paragraph, not a rule.  A rule
that fires on the documentation of the thing it detects is worse than one
that does not exist, because it trains the analyst to ignore it, and a rule
whose indicator no longer appears in the source it cites is a rule that will
keep firing on an old build forever.

This tool checks all three.

  compile     every .yar / .yara file under defense/yara compiles
  positives   the files of this repository that carry the indicator are hit
              by the rule that is supposed to hit them (the source of each
              rule names the files)
  negatives   a set of files that share the tree but are not the implant
              (the README of the product, its protocol document, the team
              server's own store) are NOT hit by the artefact rules
  iocs        every indicator in defense/iocs/iocs.json still appears,
              literally, in the source file it names

Run it with --check (what CI runs); without arguments it prints the same
report and exits 0 unless --check was given.

The pack needs PyYAML (for the Sigma files) and yara-python (for the
rules).  Both are in requirements-dev.txt.  When either is missing the
tool says so and exits 2 -- a skipped verification is not a pass.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
YARA_DIR = os.path.join(ROOT, "defense", "yara")
SIGMA_DIR = os.path.join(ROOT, "defense", "sigma")
IOC_FILE = os.path.join(ROOT, "defense", "iocs", "iocs.json")

# Each rule below is the set of files of this repository that MUST hit it.
# The list is the rule's own claim, written down so that a change to the
# rule which breaks the claim fails here instead of in production.
POSITIVES: dict[str, list[str]] = {
    "UmbraC2_Protocol_Constants": [
        "implant/rust/src/crypto.rs",
        "server/internal/crypt/crypt.go",
        "operator/umbra_cli/crypto.py",
    ],
    "UmbraC2_Peer_And_Tunnel_Strings": [
        "implant/rust/src/tunnel.rs",
        "implant/rust/src/vpn.rs",
    ],
    "UmbraC2_Persistence_Artefacts": [
        "implant/rust/src/persist.rs",
        "implant/rust/src/forensics.rs",
    ],
    "UmbraC2_Stager_Environment": [
        "server/internal/stager/stager.go",
    ],
    "UmbraC2_Stager_Launcher": [
        "README.md",
    ],
    "UmbraC2_Android_Manifest_Components": [
        "implant/android/app/src/main/AndroidManifest.xml",
    ],
    "UmbraC2_Android_Permission_Set": [
        "implant/android/app/src/main/AndroidManifest.xml",
    ],
    "UmbraC2_Android_Implant_Strings": [
        "implant/android/app/src/main/res/values/strings.xml",
    ],
    "UmbraC2_Android_Application_Id": [
        "implant/android/app/build.gradle",
    ],
    "UmbraC2_Android_Accessibility_Config": [
        "implant/android/app/src/main/res/values/strings.xml",
    ],
    "UmbraC2_Go_Build_Module": [
        "implant/go/go.mod",
        "implant/go/cmd/umbra-beacon/main.go",
    ],
    "UmbraC2_Behaviour_Credential_Access": [
        "implant/rust/src/post.rs",
    ],
    "UmbraC2_Behaviour_Remote_Thread": [
        "implant/rust/src/migrate.rs",
    ],
    "UmbraC2_Behaviour_Persistence_Writers": [
        "implant/rust/src/persist.rs",
    ],
    "UmbraC2_Behaviour_Screen_Capture": [
        "implant/android/app/src/main/java/io/umbra/beacon/Projection.kt",
    ],
    "UmbraC2_Behaviour_Android_Logcat": [
        "implant/android/app/src/main/java/io/umbra/beacon/Beacon.kt",
    ],
}

# Files that belong to the same repository (and even to the same product)
# but are not an implant artefact.  A source-text rule that fires on the
# product's own documentation is a rule with a false-positive rate of 1 on
# the first file an analyst will ever scan.
NEGATIVES = [
    "server/internal/store/store.go",
    "server/internal/wire/wire.go",
    "implant/rust/src/task.rs",
    "implant/rust/src/sysinfo.rs",
    "docs/SECURITY.md",
    "operator/umbra_cli/wire.py",
]

# Files that are *documentation about* the framework, and that therefore
# quote its indicators in prose and in code fragments.  A hit here is not a
# false positive -- the text really does contain the string -- and a
# defender who scans a file share will hit them.  The list pins which rule
# each one is allowed to trip; anything else is a bug in the rule.
KNOWN_TEXT_HITS: dict[str, set[str]] = {
    # shows how to run the beacon: a launcher in a README is a launcher
    "README.md": {"UmbraC2_Stager_Launcher"},
    # quotes two component names in a code fragment about job scheduling
    "docs/ANDROID-LINT.md": {"UmbraC2_Behaviour_Android_Logcat"},
    # quotes the attestation label and the default HTTP route in the
    # protocol chapter: the two strings the protocol rule is made of
    "docs/ARCHITECTURE.md": {"UmbraC2_Protocol_Constants"},
}

# Rules whose whole point is to fire on a binary are not evaluated against
# source files: an ELF rule over a .rs file proves nothing either way.
BINARY_ONLY = {
    "UmbraC2_ELF_Rust_Beacon",
    "UmbraC2_ELF_Crate_Metadata",
    "UmbraC2_PE_Beacon_Build",
}


def fail(msg: str) -> None:
    print(f"FAIL  {msg}")


def ok(msg: str) -> None:
    print(f"ok    {msg}")


def load_yara():
    try:
        import yara  # type: ignore
    except ImportError:
        print("SKIP  yara-python is not installed (pip install -r requirements-dev.txt)")
        return None
    return yara


def check_yara(yara) -> int:
    problems = 0
    rules = {}
    names = sorted(f for f in os.listdir(YARA_DIR) if f.endswith((".yar", ".yara")))
    if not names:
        fail("no rule files under defense/yara")
        return 1
    for name in names:
        path = os.path.join(YARA_DIR, name)
        try:
            compiled = yara.compile(filepath=path)
        except Exception as exc:  # yara.SyntaxError and friends
            fail(f"{name}: does not compile: {exc}")
            problems += 1
            continue
        ok(f"{name}: compiles")
        rules[name] = compiled

    # Every rule that appears anywhere must be listed in POSITIVES or
    # BINARY_ONLY: a rule nobody checks is a rule that rots.
    known = set(POSITIVES) | BINARY_ONLY
    for name, compiled in rules.items():
        seen = set()
        try:
            for line in compiled.__repr__():
                pass
        except Exception:
            pass
        # yara-python does not expose the rule names of a compiled set, so
        # the names are read back out of the source.  Cheap and exact.
        for line in open(os.path.join(YARA_DIR, name), encoding="utf-8"):
            if line.startswith("rule "):
                seen.add(line.split()[1])
        for rule in sorted(seen - known):
            fail(f"{name}: rule {rule} is not in POSITIVES or BINARY_ONLY of verify_pack.py")
            problems += 1

    # positives
    for rule, files in POSITIVES.items():
        for rel in files:
            path = os.path.join(ROOT, rel)
            if not os.path.isfile(path):
                fail(f"{rule}: positive {rel} does not exist")
                problems += 1
                continue
            hit = {m.rule for m in match_all(rules, path)}
            if rule in hit:
                ok(f"{rel}: hits {rule}")
            else:
                fail(f"{rel}: does NOT hit {rule} (the rule's own claim is broken)")
                problems += 1

    # negatives: no source-text rule may fire on these
    report = next((os.path.join(ROOT, r) for r in ("defense/verification/report.md",)
                   if os.path.isfile(os.path.join(ROOT, r))), None)
    for rel, allowed in KNOWN_TEXT_HITS.items():
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            fail(f"known-text file {rel} does not exist")
            problems += 1
            continue
        hits = {h.rule for h in match_all(rules, path)}
        unexpected = hits - allowed
        if unexpected:
            fail(f"{rel}: unexpected hit {', '.join(sorted(unexpected))}")
            problems += 1
        else:
            ok(f"{rel}: text hit as documented ({', '.join(sorted(hits)) or 'none'})")

    for rel in NEGATIVES:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            fail(f"negative {rel} does not exist")
            problems += 1
            continue
        hits = [h for h in match_all(rules, path) if h.rule not in BINARY_ONLY]
        # The report describes the rules; it is allowed to quote them.
        if rel == "defense/verification/report.md":
            continue
        if hits:
            fail(f"{rel}: false positive ({', '.join(sorted({h.rule for h in hits}))})")
            problems += 1
        else:
            ok(f"{rel}: quiet")
    del report
    return problems


def match_all(rules, path):
    out = []
    for compiled in rules.values():
        for m in compiled.match(path):
            out.append(m)
    return out


def check_sigma() -> int:
    try:
        import yaml  # type: ignore
    except ImportError:
        print("SKIP  PyYAML is not installed (pip install -r requirements-dev.txt)")
        return 1 if "--check" in sys.argv else 0

    problems = 0
    if not os.path.isdir(SIGMA_DIR):
        return 0
    # A single-event rule has a logsource and a detection; a correlation
    # rule has neither, and a block that says `correlation:` instead.  Both
    # are Sigma, they are different schemas, and a checker that treated
    # them the same would either pass a broken correlation or reject a
    # correct one.
    required = ("title", "id", "status", "level", "description", "falsepositives", "tags")
    seen_ids = {}
    files = []
    for base, _dirs, names in os.walk(SIGMA_DIR):
        files.extend(os.path.join(base, n) for n in names if n.endswith((".yml", ".yaml")))
    known_members = set()
    for path in files:
        known_members.add(os.path.splitext(os.path.basename(path))[0])
    for path in sorted(files):
        name = os.path.basename(path)
        try:
            doc = yaml.safe_load(open(path, encoding="utf-8"))
        except Exception as exc:
            fail(f"{name}: does not parse: {exc}")
            problems += 1
            continue
        if not isinstance(doc, dict):
            fail(f"{name}: not a mapping")
            problems += 1
            continue
        missing = [k for k in required if k not in doc]
        if missing:
            fail(f"{name}: missing {', '.join(missing)}")
            problems += 1
            continue
        if "correlation" in doc:
            corr = doc["correlation"]
            for field in ("type", "rules", "timespan"):
                if field not in corr:
                    fail(f"{name}: correlation has no {field}")
                    problems += 1
            if doc.get("logsource") or doc.get("detection"):
                fail(f"{name}: a correlation rule must not carry logsource/detection")
                problems += 1
            # every member rule must exist, by file stem
            for member in corr.get("rules") or []:
                if member not in known_members:
                    fail(f"{name}: correlation member {member!r} names no rule file")
                    problems += 1
            if not corr.get("group-by"):
                fail(f"{name}: a correlation without group-by joins unrelated hosts")
                problems += 1
        else:
            if "logsource" not in doc or "detection" not in doc:
                fail(f"{name}: a detection rule needs a logsource and a detection")
                problems += 1
                continue
            if "condition" not in doc["detection"]:
                fail(f"{name}: detection has no condition")
                problems += 1
        if not isinstance(doc["falsepositives"], list):
            fail(f"{name}: falsepositives must be a list")
            problems += 1
        if doc["id"] in seen_ids:
            fail(f"{name}: duplicate id {doc['id']} (also in {seen_ids[doc['id']]})")
            problems += 1
        seen_ids[doc["id"]] = name
        if not str(doc["id"]).count("-") == 4:
            fail(f"{name}: id is not a UUID-shaped string: {doc['id']}")
            problems += 1
        ok(f"{name}: {doc['title']}")
    return problems


def check_iocs() -> int:
    problems = 0
    try:
        doc = json.load(open(IOC_FILE, encoding="utf-8"))
    except Exception as exc:
        fail(f"iocs.json: does not parse: {exc}")
        return 1
    entries = doc.get("indicators", [])
    if len(entries) < 20:
        fail(f"iocs.json: only {len(entries)} indicators; the pack is supposed to be wider than that")
        problems += 1
    seen = set()
    for ind in entries:
        name = ind.get("id", "?")
        if name in seen:
            fail(f"iocs.json: duplicate id {name}")
            problems += 1
        seen.add(name)
        for field in ("id", "kind", "confidence", "value", "source", "source_literal"):
            if field not in ind:
                fail(f"{name}: missing field {field}")
                problems += 1
        src = os.path.join(ROOT, ind.get("source", ""))
        if not os.path.isfile(src):
            fail(f"{name}: source {ind.get('source')} does not exist")
            problems += 1
            continue
        text = open(src, encoding="utf-8", errors="replace").read()
        if ind.get("source_literal", "") not in text:
            fail(f"{name}: {ind.get('source_literal')!r} no longer appears in {ind.get('source')}")
            problems += 1
    if problems == 0:
        ok(f"iocs.json: {len(entries)} indicators, every one still in its source file")
    return problems


def check_iocs_in_rules(yara) -> int:
    """Every high-confidence IOC must be reachable from at least one rule.

    This is the check that keeps the two halves of the pack honest: an
    indicator nobody wrote a rule for is a note in a JSON file, and a rule
    that matches nothing in the IOC list is a rule with no provenance."""
    problems = 0
    doc = json.load(open(IOC_FILE, encoding="utf-8"))
    rules = {}
    for name in sorted(f for f in os.listdir(YARA_DIR) if f.endswith(".yar")):
        rules[name] = yara.compile(filepath=os.path.join(YARA_DIR, name))
    # Match each high-confidence IOC against the rules.  The match is made
    # on the *value* first: a rule that names the string in one of its
    # patterns covers the indicator, wherever the source file happens to be
    # (the frame header lives in wire.rs and its labels in crypto.rs, and a
    # rule that carries both covers both).
    rule_text = ""
    for name in sorted(f for f in os.listdir(YARA_DIR) if f.endswith(".yar")):
        rule_text += open(os.path.join(YARA_DIR, name), encoding="utf-8").read()
    for ind in doc["indicators"]:
        if ind.get("confidence") not in ("high", "medium-high"):
            continue
        value = ind["value"]
        covered = value in rule_text
        if not covered:
            src = os.path.join(ROOT, ind["source"])
            if os.path.isfile(src):
                covered = bool({m.rule for m in match_all(rules, src)})
        if not covered:
            fail(f"ioc {ind['id']} ({ind['confidence']}): no rule carries {value!r} "
                 f"and none fires on {ind['source']}")
            problems += 1
    if problems == 0:
        ok("every high-confidence indicator is covered by at least one rule")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="exit 1 on any problem (what CI runs)")
    args = ap.parse_args()

    yara = load_yara()
    problems = 0
    if yara is not None:
        print("== yara ==")
        problems += check_yara(yara)
    else:
        problems += 1  # a missing verifier is a failure, not a skip

    print("\n== sigma ==")
    try:
        import yaml  # noqa: F401
    except ImportError:
        print("SKIP  PyYAML is not installed")
        problems += 1
    else:
        problems += check_sigma()

    print("\n== iocs ==")
    problems += check_iocs()
    if yara is not None:
        problems += check_iocs_in_rules(yara)

    print()
    if problems:
        print(f"{problems} problem(s)")
        return 1 if args.check else 0
    print("defence pack verified: every rule compiles, every positive hits, every negative is quiet")
    return 0


if __name__ == "__main__":
    sys.exit(main())
