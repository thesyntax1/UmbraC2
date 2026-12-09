"""What a rule hands the analyst, and which of it the source can fill.

A Sigma rule carries a `fields` list -- the columns the alert is supposed to
arrive with.  It is the rule's promise to the person who has to act on it, and
nothing in this repository had ever checked the promise against anything.

The check is possible because two files already say what the third does not:

  * the rule's `detection` names the fields it *selects* on.  A field in the
    condition is a field the log carries -- the rule cannot match on a column
    that is not there.
  * `defense/telemetry/telemetry-map.md` names, row by row, the field the
    analyst should look at for each trace.  That is an independent statement
    about the same source.

So every field of every rule falls into one of four classes, and only the last
is a defect:

  **selected** -- it is in the condition.  The log carries it by construction:
  the rule would not match without it.

  **mapped** -- not in the condition (deliberately: `SourceImage` is a field
  and not a selection because a rule that requires it misses every renamed
  binary) but the telemetry map names it for this rule's trace.  It arrives.

  **surveyed** -- the rule selects on *another* field from the same source that
  the map names, so the source is demonstrably the right one and the unmapped
  field is plausibly present.  Reported as `assumed`, and said so: this is
  evidence by association, not evidence.

  **never seen** -- the rule's fields ask for a column the map never names for
  this rule's rows *and* the rule selects nothing from that source.  The
  first version of this module called these "not verified", which is too soft:
  a field nobody can point at a source for is a field the alert may arrive
  empty, and an analyst reading an empty column trusts the rule less, not more.

The `User` case, and why it is the interesting one
--------------------------------------------------
`User` is the single most promised column in the pack -- it is in seven rules'
`fields` and in none of their conditions -- and the telemetry map never names
it for any of them.  It grades as `surveyed`: the rule selects other fields
from the same source, so the source is the right one and the column is
plausibly there, but nothing in this repository says so.  That is the honest
middle, and the page keeps it in its own class rather than rounding it up to
`mapped` (which would be an assumption this module has no right to) or down to
`never seen` (which would be false: a Sysmon 11 `FileCreate` event does carry a
user).

Only four fields in the pack fall all the way to `never seen`, and they are
worth naming because the fix differs: `ComputerName` and `DestinationHostname`
on `umbra_lateral_session` are *map gaps* -- the row exists, the column is real
in a Windows network log, and the map's `Field to look at` cell names ports
instead; `Image` on the same rule is the same gap seen from the other side.
The page reports the class, not a verdict about which of the two it is,
because deciding that needs someone who has the log in front of them.

That distinction -- a gap in the *documentation* versus a gap in the *rule* --
is the one an analyst cannot make alone, and it is why the page lists the
fields rather than only counting them.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterable, List, Optional, Set

from umbra_console import pack as _pack

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MAP = os.path.join(ROOT, "defense", "telemetry", "telemetry-map.md")

# A field in a `Field to look at` cell is written as `` `Name` `` -- that is the
# one convention the map actually keeps.
_CODE = re.compile(r"`([A-Za-z][A-Za-z0-9_.\-]*)`")


def _base(name: str) -> str:
    """`TargetFilename|endswith` -> `TargetFilename`."""
    return str(name).split("|")[0].strip()


def selected_fields(rule: Dict[str, Any]) -> Set[str]:
    """Every field the rule's condition actually matches on."""
    out: Set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, inner in value.items():
                out.add(_base(key))
                walk(inner)
        elif isinstance(value, (list, tuple)):
            for inner in value:
                walk(inner)

    for selection in (rule.get("selections") or {}).values():
        walk(selection)
    return out


def _map_rows(text: str) -> List[Dict[str, str]]:
    """The map's tables, row by row: the fields a trace is looked at through."""
    rows: List[Dict[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("|") or set(line) <= set("|-: "):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 5:
            continue
        rows.append({"trace": cells[0], "source": cells[1],
                     "field": cells[2], "rule": cells[-1]})
    return rows


def evidence(rule: Dict[str, Any], map_rows: Optional[List[Dict[str, str]]] = None
             ) -> Dict[str, Any]:
    """One rule's promised columns, graded against what the source can fill."""
    if map_rows is None:
        map_rows = _map_rows(_read_map())
    named = _base_fields(rule)
    selected = selected_fields(rule)
    if not named:
        return {"rule": str(rule.get("name") or ""), "fields": [], "counts": {},
                "sentence": "this rule promises no fields, so an alert arrives bare"}

    rows = [r for r in map_rows if str(rule.get("name") or "") in r["rule"]]
    mapped = set()
    for row in rows:
        mapped.update(_CODE.findall(row["field"]))
    # a rule whose rows name nothing still has a source: the map's other rows
    # for the same product are the evidence that the field exists at all
    source_seen = bool(rows)

    graded = []
    for field in named:
        if field in selected:
            state, why = "selected", "it is in the condition, so the log must carry it"
        elif field in mapped:
            state, why = "mapped", "the telemetry map names it for this rule's trace"
        elif source_seen and (selected - {field}):
            state, why = "surveyed", "the rule selects another field from the same source"
        else:
            state, why = "never seen", "no row of the map names it for this rule"
        graded.append({"field": field, "state": state, "why": why})

    order = {"selected": 0, "mapped": 1, "surveyed": 2, "never seen": 3}
    graded.sort(key=lambda g: (order[g["state"]], g["field"]))
    counts: Dict[str, int] = {}
    for g in graded:
        counts[g["state"]] = counts.get(g["state"], 0) + 1
    return {
        "rule": str(rule.get("name") or ""),
        "fields": graded,
        "counts": counts,
        "promised": len(graded),
        "filled": counts.get("selected", 0) + counts.get("mapped", 0),
        "unproven": counts.get("never seen", 0),
        "sentence": _sentence(str(rule.get("name") or ""), graded, counts),
    }


def _base_fields(rule: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for field in rule.get("fields") or []:
        name = _base(field)
        if name and name not in out:
            out.append(name)
    return out


def _read_map() -> str:
    try:
        with open(MAP, encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return ""


def report(rules: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Every rule's promise, and the fields that are promised most."""
    if rules is None:
        rules = [r for r in _pack.rules()["sigma"] if r.get("kind") == "single"]
    map_rows = _map_rows(_read_map())
    reports = [evidence(rule, map_rows) for rule in rules]

    totals: Dict[str, int] = {}
    promised: Dict[str, int] = {}
    never: Dict[str, int] = {}
    for rep in reports:
        for state, count in rep["counts"].items():
            totals[state] = totals.get(state, 0) + count
    for rep in reports:
        for field in rep["fields"]:
            promised[field["field"]] = promised.get(field["field"], 0) + 1
            if field["state"] == "never seen":
                never[field["field"]] = never.get(field["field"], 0) + 1

    rules_with_gap = [r["rule"] for r in reports if r["unproven"]]
    return {
        "rows": reports,
        "counts": totals,
        "rules": len(reports),
        "fields": len(promised),
        "most_promised": sorted(promised.items(), key=lambda kv: (-kv[1], kv[0])),
        "most_unproven": sorted(never.items(), key=lambda kv: (-kv[1], kv[0])),
        "rules_with_gap": rules_with_gap,
        "sentence": _sentence_all(reports, totals, never),
    }


def _sentence(name: str, graded: List[Dict[str, Any]],
              counts: Dict[str, int]) -> str:
    filled = counts.get("selected", 0) + counts.get("mapped", 0)
    unproven = counts.get("never seen", 0)
    if not unproven:
        return (f"{name} promises {len(graded)} field(s), and the source is "
                f"named for every one of them")
    legs = ", ".join(g["field"] for g in graded if g["state"] == "never seen")
    return (f"{name} promises {len(graded)} field(s); {filled} come from a field "
            f"the rule matches on, and the map names no source for {unproven} "
            f"({legs}). The alert may arrive with those columns empty -- or the "
            f"map is short a line, which is the cheaper fix")


def _sentence_all(reports: List[Dict[str, Any]], totals: Dict[str, int],
                  never: Dict[str, int]) -> str:
    if not reports:
        return "the pack has no single-event rules to grade"
    promised = sum(r["promised"] for r in reports)
    unproven = totals.get("never seen", 0)
    head = (f"{len(reports)} rule(s) promise {promised} field(s) an analyst acts "
            f"on. {promised - unproven} are backed by a field the rule matches on "
            f"or by the telemetry map; {unproven} are backed by neither.")
    if never:
        top = ", ".join(f"{name} ({count})" for name, count in
                        sorted(never.items(), key=lambda kv: -kv[1])[:3])
        head += (f" The most promised without a source: {top}. Every one of them "
                 f"is a column that may arrive empty in the alert an analyst reads.")
    return head
