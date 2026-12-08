#!/usr/bin/env python3
"""Run pySigma's own validators over the pack, and hold it to the result.

`sigma check` exists, and it is the closest thing the Sigma ecosystem has to
a specification test.  Two things stop it being usable in CI as it stands:

  * `--exclude` does not take, so the tag validators run and fetch the MITRE
    ATT&CK feed from the network.  A CI job that needs an external feed to
    lint its own rules is a job that fails when the feed is down, and this
    repository's CI already has a rule about that.
  * `SIGMA_VALIDATORS` has the shape `module:Class:module:Class`, so the same
    classes cannot be named twice -- and the validators worth running are
    spread over one module.

So this tool instantiates the validators directly, with the ones that need a
network feed named and skipped *loudly*: the set that ran is printed, so a
green result is a statement about a known list and not about "the linter".

What it found on the first run
------------------------------
Three rules defined a selection their condition never referenced:

  * the HTTP check-in described a beacon's body size and never used it, so the
    rule fired on any POST to the path;
  * the credential rule described the caller and never used it, which is the
    right call for a field but was written as a dead selection;
  * the injection rule described its target processes and never used them, so
    it fired on *any* remote thread from the staged copy.

The first was fixed by putting the size in the condition (it narrows a real
finding); the second by deleting the selection and saying why in `fields`; the
third by putting the target in the condition, which is what makes the rule
about injection rather than about threads.

Usage
-----
    python3 defense/tools/lint.py            # run, print, exit 1 on an issue
    python3 defense/tools/lint.py --list     # the validators and why each

Exit codes
----------
    0   every validator that ran found nothing
    1   at least one issue
    2   could not run (pySigma missing, a rule that will not parse)

The tag validators are NOT run, and this is the reason: they download MITRE
ATT&CK's tactic list at validation time.  The pack's tags are checked against
the `mitre_attack` metadata in each rule by verify_pack.py instead, which is
weaker and offline.  That trade is stated in RENDERING.md, next to the
other places where a translated rule is looser than its original.
"""

from __future__ import annotations

import argparse
import glob
import os
import pkgutil
import importlib
import inspect
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SIGMA_DIR = os.path.join(ROOT, "defense", "sigma")

# Validators that need nothing but the rule.  Every one of these is a
# statement about the rule's own consistency -- a dangling detection, a
# duplicate id, a modifier that contradicts another -- and all of them are
# offline.
OFFLINE = [
    "AllOfThemConditionValidator",
    "ControlCharacterValidator",
    "CustomAttributesValidator",
    "DanglingConditionValidator",
    "DanglingDetectionValidator",
    "DoubleWildcardValidator",
    "DuplicateFilenameValidator",
    "DuplicateNameValidator",
    "DuplicateReferencesValidator",
    "DuplicateTagValidator",
    "DuplicateTitleValidator",
    "EscapedWildcardValidator",
    "FieldnameLogsourceValidator",
    "FilenameLengthValidator",
    "IdentifierExistenceValidator",
    "IdentifierUniquenessValidator",
    "InvalidModifierCombinationsValidator",
    "NumberAsStringValidator",
    "SpecificInsteadOfGenericLogsourceValidator",
    "ThemConditionWithSingleDetectionValidator",
    "WildcardsInsteadOfModifiersValidator",
]

# Named, not silently absent.  If one of these becomes offline, delete the
# row and add it above -- the list is the claim.
SKIPPED = {
    "ATTACKTagValidator": "downloads the MITRE ATT&CK tactic list",
    "CARTagValidator": "downloads the CAR analytics list",
    "CVETagValidator": "downloads the CVE list",
    "D3FENDTagValidator": "downloads the D3FEND list",
    "DetectionTagValidator": "downloads the Sigma detection-tag list",
    "NamespaceTagValidator": "needs the rule's namespace, not set here",
    "STPTagValidator": "downloads the STP list",
    "SigmaTagValidator": "downloads the Sigma tag list",
    "TLPTagValidator": "depends on which TLP version the rule uses",
    "TLPv1TagValidator": "depends on which TLP version the rule uses",
    "TLPv2TagValidator": "depends on which TLP version the rule uses",
    "TagFormatValidator": "downloads the tag list",
}


def validators():
    """Instantiate the offline validators; return (list, missing names)."""
    core = importlib.import_module("sigma.validators.core")
    classes = {}
    for module_name in [m.name for m in pkgutil.iter_modules(core.__path__)]:
        module = importlib.import_module(f"sigma.validators.core.{module_name}")
        for name, obj in inspect.getmembers(module, inspect.isclass):
            if name in OFFLINE and obj.__module__.startswith("sigma.validators"):
                classes[name] = obj
    built, missing = [], []
    for name in OFFLINE:
        cls = classes.get(name)
        if cls is None:
            missing.append(name)
            continue
        try:
            built.append((name, cls()))
        except TypeError:
            # An abstract base; it exists to be subclassed.
            missing.append(name)
    return built, missing


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", action="store_true", help="print what runs and what does not")
    ap.add_argument("--rules", metavar="DIR", default=None,
                    help="lint this directory instead of defense/sigma (used by "
                         "the test that proves this tool can fail)")
    args = ap.parse_args()

    try:
        import sigma  # noqa: F401
        from sigma.collection import SigmaCollection
        import yaml
    except ImportError:
        print("lint: pySigma is not installed (pip install -r requirements-dev.txt)",
              file=sys.stderr)
        return 2

    built, missing = validators()
    if args.list:
        for name, _ in built:
            print(f"runs     {name}")
        for name in missing:
            print(f"MISSING  {name}  (not in this pySigma; the list above is a "
                  f"statement about a version, so this is a finding)")
        for name, why in SKIPPED.items():
            print(f"skipped  {name}  -- {why}")
        return 0

    if missing:
        # A validator that disappeared is a check that silently stopped
        # running, which is the failure this tool exists to prevent.
        print(f"FAIL  {len(missing)} validator(s) named in this file do not exist "
              f"in the installed pySigma: {', '.join(missing)}", file=sys.stderr)
        return 2

    paths = sorted(glob.glob(os.path.join(args.rules or SIGMA_DIR, "*.yml")))
    docs = []
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            docs.append(yaml.safe_load(handle))
    collection = SigmaCollection.from_dicts(docs)

    issues = []
    for rule in collection.rules:
        for name, validator in built:
            for issue in validator.validate(rule):
                issues.append((rule.name or rule.title, name, issue))

    if issues:
        for rule_name, validator, issue in issues:
            # pySigma's own message says "a detection is not referenced from
            # condition".  Which one is the whole question -- the pack's three
            # bugs were three different selections -- so every field the issue
            # carries is printed, not just its description.
            details = {key: value for key, value in vars(issue).items()
                       if not key.startswith("_")
                       and isinstance(value, (str, int, float, bool))}
            print(f"FAIL  {rule_name}: {type(issue).__name__}: "
                  f"{getattr(issue, 'description', issue)}")
            if details:
                print("        " + "  ".join(f"{k}={v}" for k, v in details.items()))
            path = getattr(issue, "path", None)
            if path:
                print(f"        at {'/'.join(str(p) for p in path)}")
        print(f"\n{len(issues)} issue(s) from {len(built)} validator(s) over "
              f"{len(collection.rules)} rule(s)")
        return 1

    print(f"ok    {len(built)} validator(s) over {len(collection.rules)} rule(s): "
          f"nothing to report")
    return 0


if __name__ == "__main__":
    sys.exit(main())
