"""Does the pack still describe the code?  Each indicator, against its source.

`defense/iocs/iocs.json` says where every indicator came from: a file, the
literal it was read out of, and the line.  That provenance is what makes the
pack trustworthy, and it is also a claim that decays -- the implant gets
refactored, a constant moves or is renamed, and the indicator keeps sitting in
the JSON looking exactly as authoritative as it did the day it was collected.
Nothing in the repository checked the claim after the day it was written.

This module checks it:

  * every indicator's `source` file exists;
  * the `source_literal` it quotes still appears in that file;
  * the `source_ref` line still contains it (a literal that moved is a weaker
    finding than a literal that vanished, and the two are reported apart);
  * and the pack's own claim about its revision -- `source_revision` -- still
    matches the tree it is sitting in.

The four outcomes are different findings and must not be collapsed into one
"ok":

  present          the literal is in the file, on the line named
  moved            the literal is in the file, not on the line named
  missing          the file exists and the literal is gone -- the pack is stale
  no source        the file is gone, or the indicator names no source at all

`missing` is the one that matters.  An indicator whose literal no longer
exists is a rule a deployment will keep looking for and never find, and the
symptom is silence -- the same symptom as a rule that simply did not match.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
IOCS = os.path.join(ROOT, "defense", "iocs", "iocs.json")


def load() -> Dict[str, Any]:
    """The indicator set, or an empty one with the reason it is empty."""
    try:
        with open(IOCS, encoding="utf-8") as handle:
            data = json.load(handle)
    except OSError as exc:
        return {"available": False, "reason": str(exc), "indicators": []}
    except ValueError as exc:
        return {"available": False, "reason": f"iocs.json does not parse: {exc}",
                "indicators": []}
    data["available"] = True
    return data


def _read_lines(path: str) -> Optional[List[str]]:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().splitlines()
    except OSError:
        return None


def check_one(indicator: Dict[str, Any]) -> Dict[str, Any]:
    """One indicator against the file it says it came from."""
    ident = str(indicator.get("id") or "")
    source = str(indicator.get("source") or "")
    literal = str(indicator.get("source_literal") or "")
    ref = indicator.get("source_ref")

    if not source:
        return {"id": ident, "state": "no source", "source": "", "line": None,
                "note": "the entry names no file, so nothing can be checked"}
    path = os.path.join(ROOT, source)
    lines = _read_lines(path)
    if lines is None:
        return {"id": ident, "state": "no source", "source": source, "line": None,
                "note": f"{source} is not in the tree"}

    # An entry with no literal is checked by file only: the file is the claim.
    if not literal:
        return {"id": ident, "state": "present", "source": source, "line": None,
                "note": "no literal to look for; the file is the claim and it is there"}

    hits = [number for number, text in enumerate(lines, 1) if literal in text]
    if not hits:
        return {"id": ident, "state": "missing", "source": source, "line": None,
                "note": f"the literal {literal!r} is no longer in {source}"}
    try:
        wanted = int(ref)
    except (TypeError, ValueError):
        wanted = None
    if wanted is not None and wanted in hits:
        return {"id": ident, "state": "present", "source": source, "line": wanted,
                "note": "the literal is on the line the entry names"}
    return {"id": ident, "state": "moved", "source": source, "line": hits[0],
            "named": wanted,
            "note": f"the literal is on line {hits[0]}, the entry says {wanted}"}


def report() -> Dict[str, Any]:
    """Every indicator, checked, with the counts a page leads with."""
    data = load()
    if not data.get("available"):
        return {"available": False, "reason": data.get("reason", ""), "rows": [],
                "counts": {}, "sentence": "the indicator set could not be read"}
    rows = [check_one(indicator) for indicator in data.get("indicators") or []]
    counts: Dict[str, int] = {}
    for row in rows:
        counts[row["state"]] = counts.get(row["state"], 0) + 1
    stale = counts.get("missing", 0) + counts.get("no source", 0)

    # the revision the pack was collected against, and the one it is in now.
    # `source_revision` is "working tree" when the collector ran on an
    # uncommitted checkout, which is not a revision and cannot be compared --
    # saying "does not match" about it would be a false finding, so the page
    # gets a third state and says which one it is looking at.
    claimed = str(data.get("source_revision") or "")
    actual = _revision()
    # the collector writes `working tree` and then explains itself in the same
    # string, so the test is a prefix and not an equality -- an equality test
    # here reported a comparable revision for a pack that never had one
    comparable = bool(claimed) and not claimed.startswith("working tree") and bool(actual)
    revision = {
        "claimed": claimed[:12],
        "actual": actual[:12],
        "comparable": comparable,
        "matches": bool(comparable and actual.startswith(claimed)),
        "state": ("not comparable: the pack was collected on a working tree"
                  if not comparable else
                  "the pack matches the tree" if actual.startswith(claimed) else
                  "the pack was collected against a different revision"),
    }

    # "moved" is not a fault.  A line number is the weakest of the three
    # claims an entry makes -- a refactor that adds a comment above a constant
    # moves it without changing anything the indicator means.  What matters is
    # that the literal is still in the file at all, and the sentence has to say
    # which of the two it is telling the reader about.
    sentence = (
        f"{len(rows)} indicator(s). Every one names a file, and {counts.get('present', 0) + counts.get('moved', 0)} "
        f"of them still contain the literal the pack quotes; {counts.get('moved', 0)} of those "
        f"are on a different line than the entry says, which a comment can cause. {stale} are "
        f"gone, and a gone literal is a rule that will never fire and never say so."
    )
    return {
        "available": True,
        "rows": rows,
        "counts": counts,
        "stale": stale,
        "revision": revision,
        "schema": data.get("schema", ""),
        "generated_by": data.get("generated_by", ""),
        "sentence": sentence,
    }


def _revision() -> str:
    """The revision this tree is at, if git can say.

    Not a subprocess: this runs inside a request.  `.git/HEAD` and the ref file
    are enough for a branch checkout, and a tree without git (a release
    tarball) reports an empty string rather than an error.
    """
    git = os.path.join(ROOT, ".git")
    try:
        with open(os.path.join(git, "HEAD"), encoding="utf-8") as handle:
            head = handle.read().strip()
        if head.startswith("ref: "):
            ref = os.path.join(git, head[5:].strip())
            with open(ref, encoding="utf-8") as handle:
                return handle.read().strip()
        return head
    except OSError:
        return ""
