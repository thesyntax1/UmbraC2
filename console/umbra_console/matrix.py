"""The ATT&CK wall, with the pack's answer written on each square.

The server already has a coverage map: `attack.coverage` counts the finished
tasks that touch each technique.  That is the offensive half of the picture --
what this engagement has actually done -- and it is a table of numbers.

The defensive half lives in `defense/`: every technique's work is a set of task
kinds, and every kind has a verdict in the coverage table.  Put together, each
square of the wall answers the question an operator and a detection lead argue
about:

    this technique is one we use -- would anybody see it?

That answer is not the technique's, it is the *kinds'*: `T1055` is `inject`,
which the pack sees (Sysmon 8); `T1056` is `keylog`, which nothing sees.  So a
technique is `seen` when every kind it covers is seen, `partly` when some are,
and `silent` when none is -- and a technique nobody has used is shown as
unused rather than hidden, because the wall is a map of what is possible, not
a receipt for what happened.

The kinds come from `server/internal/attack/attack.go`, read rather than copied,
for the reason every other reader in this console exists: a kind added to the
table must appear here without anybody editing a second file, and a kind the
table has never heard of must show up as unmapped rather than vanish.

Where the server's own report is available (`attack.coverage`), its `tasks` and
`last` are used and this module does not recompute them.  Where it is not, the
wall is still drawn, with every technique `unused` -- and the page says the
usage numbers are unavailable instead of drawing zeros that mean "no data".
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

from umbra_console import exposure as _exposure

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ATTACK_GO = os.path.join(ROOT, "server", "internal", "attack", "attack.go")

# The order the wall is read in: the kill chain, as MITRE orders it.  A tactic
# this list does not name is kept and shown last rather than dropped.
TACTICS = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact",
]


def _read() -> str:
    try:
        with open(ATTACK_GO, encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return ""


def table() -> List[Dict[str, Any]]:
    """The wall as the server declares it: id, name, tactic, kinds.

    The Go is a literal table of structs and the parser reads exactly that
    shape.  A technique written some other way is skipped rather than guessed,
    and `parsed` in the report says how many were found so a silent skip is
    visible.
    """
    source = _read()
    if not source:
        return []
    out: List[Dict[str, Any]] = []
    # `{ID: "T1082", Name: "...", Tactic: "...",\n\t\tKinds: []string{"a", "b"}},`
    pattern = re.compile(
        r'\{ID:\s*"([^"]+)",\s*Name:\s*"([^"]+)",\s*Tactic:\s*"([^"]+)",\s*'
        r'Kinds:\s*\[\]string\{([^}]*)\}\s*\}', re.S)
    for match in pattern.finditer(source):
        kinds = re.findall(r'"([^"]+)"', match.group(4))
        out.append({"id": match.group(1), "name": match.group(2),
                    "tactic": match.group(3), "kinds": kinds})
    return out


def _verdicts(kinds: List[str]) -> Dict[str, Any]:
    """How the pack sees one technique, from the verdicts of its kinds."""
    rows = []
    for kind in kinds:
        found = _exposure.for_kind(kind)
        rows.append({
            "kind": kind,
            "verdict": found["verdict"] if found else "unclassified",
            "rule": (found or {}).get("rule", ""),
            "source": (found or {}).get("source", ""),
        })
    states = [r["verdict"] for r in rows]
    seen = [r for r in rows if r["verdict"] in ("covered", "partial")]
    silent = [r for r in rows if r["verdict"] in ("blind", "unclassified")]
    if not rows:
        state = "unmapped"
    elif not silent:
        state = "seen"
    elif not seen:
        state = "silent"
    else:
        state = "partly"
    return {
        "state": state,
        "rules": sorted({r["rule"] for r in rows if r["rule"]}),
        "sources": sorted({r["source"] for r in rows if r["source"]}),
        "seen": [r["kind"] for r in seen],
        "silent": [r["kind"] for r in silent],
    }


def wall(usage: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Every technique, what the engagement did with it, and what would see it.

    `usage` is the server's own `attack.coverage` answer when the caller has
    it.  Absent, every technique is `unused` and `usage_known` is False -- which
    the page must draw differently from a zero, because a zero is a fact and a
    missing number is not.
    """
    techniques = table()
    by_id = {}
    if usage:
        by_id = {str(t.get("id")): t for t in usage.get("techniques") or []}
    usage_known = usage is not None

    squares = []
    for technique in techniques:
        report = _verdicts(technique["kinds"])
        used = by_id.get(technique["id"]) or {}
        tasks = used.get("tasks")
        squares.append({
            **technique,
            **report,
            "tasks": tasks if isinstance(tasks, int) else (0 if usage_known else None),
            "agents": used.get("agents") or [],
            "last": used.get("last"),
            "used": bool(tasks) if usage_known else None,
        })

    # the wall is grouped by tactic, in kill-chain order, with an unknown tactic
    # kept at the end rather than dropped
    columns: List[Dict[str, Any]] = []
    order = [t for t in TACTICS] + sorted({s["tactic"] for s in squares} - set(TACTICS))
    for tactic in order:
        column = [s for s in squares if s["tactic"] == tactic]
        if not column:
            continue
        counts: Dict[str, int] = {}
        for square in column:
            counts[square["state"]] = counts.get(square["state"], 0) + 1
        columns.append({
            "tactic": tactic,
            "squares": column,
            "counts": counts,
            "used": sum(1 for s in column if s["used"]),
        })

    counts: Dict[str, int] = {}
    for square in squares:
        counts[square["state"]] = counts.get(square["state"], 0) + 1
    used_count = sum(1 for s in squares if s["used"]) if usage_known else None
    unmapped = usage.get("unmapped") if usage else None

    return {
        "total": len(squares),
        "columns": columns,
        "counts": counts,
        "used": used_count,
        "usage_known": usage_known,
        "unmapped": unmapped or [],
        "coverages": usage.get("covered") if usage else None,
        "sentence": _sentence(len(squares), counts, used_count, usage_known, unmapped),
    }


def _sentence(total: int, counts: Dict[str, int], used: Optional[int],
              usage_known: bool, unmapped: Optional[List[str]]) -> str:
    if not total:
        return ("the server's ATT&CK table could not be read, so the wall has "
                "nothing on it")
    seen = counts.get("seen", 0)
    partly = counts.get("partly", 0)
    silent = counts.get("silent", 0)
    head = (f"{total} technique(s) on the wall. {seen} are seen by a rule for every kind "
            f"they cover, {partly} for some of it, and {silent} for none of it.")
    if usage_known:
        head += f" {used} of them are techniques this engagement has actually run."
    else:
        head += (" The server's usage report did not come back, so no square claims "
                 "to have been used.")
    if unmapped:
        head += (f" {len(unmapped)} finished kind(s) are on no square: "
                 f"{', '.join(unmapped[:5])} -- the wall has fallen behind the implants.")
    return head
