"""What the rules say they catch, against what the wall says there is.

The pack has two independent descriptions of the same thing and they were
never compared:

  * a Sigma rule carries `attack.t1055`-style tags -- the author's *claim*
    about which technique the rule detects;
  * the wall (`matrix.py`) is built from `attack.go`, where each technique
    lists the task kinds that carry it -- the *map* from technique to work.

Those are not two spellings of one fact.  A tag says "this rule looks for
T1055"; the map says "T1055 is `inject`".  They can disagree in three ways,
and the three want three different fixes, which is why this module keeps them
apart instead of reporting one "mismatch" number:

  **covered by claim** -- the rule tags T1055 *and* the map agrees the
  technique is the one an `inject` task performs.  The rule is anchored to the
  right technique, and the wall's verdict for the square comes from the kinds.
  Nothing to do.

  **tag only** -- a rule tags a technique the wall does not have at all
  (T1036 "Masquerading", T1053 "Scheduled Task/Job", T1071 "Application Layer
  Protocol").  The pack is detecting something the engagement's own map never
  describes, so the wall cannot show it and the coverage table cannot score it.
  The rule is not wrong -- it is aimed outside the map, and an operator reading
  the wall would not know it exists.

  **map only** -- a technique sits on the wall and no rule tags it, while the
  kinds that carry it are priced as *seen* or *partly* by the coverage table.
  This is the quiet one and the reason the page exists: the wall says "a rule
  watches this" (because the kinds are covered) but no rule claims the
  technique, so the score rests on the kind's coverage and not on a rule aimed
  at the technique.  It is not a contradiction -- a kind can be covered by a
  rule about a different technique -- but it means the square's green is
  *inherited*, and an auditor asking "which rule catches T1113?" gets an
  answer that names a rule about a staged copy.

Tags are read with the sub-technique collapsed: `attack.t1055.001` claims
T1055, because the wall has no sub-technique rows and a claim one level deeper
is still a claim about the parent.  A tag that is not a technique
(`attack.execution`, `attack.credential_access`) is a tactic tag and is not a
claim about a square.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from umbra_console import matrix as _matrix
from umbra_console import pack as _pack

# `attack.t1055`, `attack.t1055.001`, `attack.T1055` -- a technique tag.
_TECHNIQUE_TAG = re.compile(r"^attack\.t(\d{4})(?:\.(\d{3}))?$", re.I)


def _technique_of(tag: str) -> Optional[str]:
    """`attack.t1055.001` -> `T1055`; a tactic tag -> None."""
    match = _TECHNIQUE_TAG.match(str(tag).strip())
    if not match:
        return None
    return "T" + match.group(1)


def _wall_index() -> Dict[str, Dict[str, Any]]:
    """The wall, keyed by technique id, from the one table that owns it."""
    index: Dict[str, Dict[str, Any]] = {}
    for column in _matrix.wall(None)["columns"]:
        for square in column["squares"]:
            index[square["id"]] = square
    return index


def report(rules: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Every technique's two descriptions, side by side.

    `rules` defaults to the pack's own Sigma rules, read through `pack.py`, so
    the page and the `Rules` page cannot disagree about which rules exist.
    """
    if rules is None:
        rules = _pack.rules()["sigma"]
    wall = _wall_index()

    # technique -> the rules that name it, and the deepest tag each used
    claims: Dict[str, List[Dict[str, str]]] = {}
    for rule in rules:
        seen_here: Dict[str, str] = {}
        for tag in rule.get("tags") or []:
            technique = _technique_of(tag)
            if technique and technique not in seen_here:
                seen_here[technique] = str(tag)
        for technique, tag in seen_here.items():
            claims.setdefault(technique, []).append({
                "rule": rule.get("name") or "",
                "title": rule.get("title") or "",
                "level": rule.get("level") or "",
                "file": rule.get("file") or "",
                "tag": tag,
            })

    rows: List[Dict[str, Any]] = []
    for technique, square in wall.items():
        claimed = claims.get(technique, [])
        rows.append({
            "technique": technique,
            "name": square.get("name", ""),
            "tactic": square.get("tactic", ""),
            "kinds": square.get("kinds") or [],
            "state": square.get("state", ""),
            "rules": sorted(claim["rule"] for claim in claimed),
            "claims": claimed,
            "verdict": "both" if claimed else "map-only",
        })
    for technique, claimed in claims.items():
        if technique in wall:
            continue
        rows.append({
            "technique": technique,
            "name": "",
            "tactic": "",
            "kinds": [],
            "state": "off-map",
            "rules": sorted(claim["rule"] for claim in claimed),
            "claims": claimed,
            "verdict": "tag-only",
        })

    order = {"both": 0, "map-only": 1, "tag-only": 2}
    rows.sort(key=lambda r: (order.get(r["verdict"], 9), r["technique"]))
    counts: Dict[str, int] = {}
    for row in rows:
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1

    inherited = [r for r in rows
                 if r["verdict"] == "map-only" and r["state"] in ("seen", "partly")]
    off_map = [r for r in rows if r["verdict"] == "tag-only"]
    return {
        "rows": rows,
        "counts": counts,
        "total": len(rows),
        "on_the_wall": len(wall),
        "tagged": len([r for r in rows if r["rules"]]),
        "inherited": [{"technique": r["technique"], "name": r["name"],
                       "state": r["state"], "kinds": r["kinds"]}
                      for r in inherited],
        "off_map": [{"technique": r["technique"], "rules": r["rules"]}
                    for r in off_map],
        "sentence": _sentence(counts, len(wall), len(inherited), len(off_map)),
    }


def _sentence(counts: Dict[str, int], wall: int, inherited: int,
              off_map: int) -> str:
    if not wall:
        return ("the server's ATT&CK table could not be read, so there is "
                "nothing to hold the rules against")
    both = counts.get("both", 0)
    head = (f"{wall} technique(s) on the wall. {both} are claimed by a rule "
            f"and mapped to a kind, {inherited} are mapped and priced as seen "
            f"without any rule naming them, and {off_map} are claimed by a "
            f"rule the wall does not describe.")
    if inherited:
        head += (" The squares marked seen without a claim inherit that "
                 "verdict from their kinds: a rule watches the *act*, not the "
                 "technique, so \"which rule catches this\" has no answer on "
                 "the wall.")
    return head
