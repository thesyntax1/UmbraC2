"""Will this rule fire in *this* deployment?  The logsource against the map.

A Sigma rule names the log it reads: `category: process_access`, `product:
windows`.  Whether that log exists is not in the rule and not in the pack --
it is in the deployment.  A rule that reads Sysmon 10 on a host with no Sysmon
enabled parses, renders to four targets, passes CI, deploys to the SIEM, and
returns nothing forever.  Nobody gets an error; the rule shows as green.

`defense/telemetry/telemetry-map.md` is where this repository already writes
down which trace each act leaves and whether a stock host records it ("Out of
the box").  That column is the answer, and it was only readable by a human.

This module reads the map and the rule files and answers per rule:

  * the logsource the rule declares;
  * the telemetry row(s) the map names for that rule;
  * whether the map says a stock host records it, and what it needs first
    (Sysmon, an auditd watch, an EDR hook, the resolver, the proxy);
  * and a verdict: `ready`, `needs a setting`, `needs a product you may not
    have`, or `unknown` when the map does not mention the rule at all.

`unknown` is a real answer and is shown.  A rule the telemetry map has never
heard of is a rule nobody has reasoned about, and reporting it as `ready`
because nothing said otherwise is how a pack grows dead rules.

The mapping is not guessed from the rule text: the map's own `Rule` column
names the file.  Where the map names a family (`umbra_persistence_*`) the
member rules inherit the family's rows.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MAP = os.path.join(ROOT, "defense", "telemetry", "telemetry-map.md")
SIGMA = os.path.join(ROOT, "defense", "sigma")

# What "Out of the box" means, in the order the page cares about.  The map's
# column holds prose, so the classification is by what the prose contains --
# written out here rather than hidden in an if-chain, so it can be argued with.
NEEDS = [
    ("sysmon", "Sysmon"),
    ("auditd", "auditd"),
    ("edr", "an EDR"),
    ("resolver", "a resolver log"),
    ("proxy", "a proxy or Zeek"),
    ("zeek", "a proxy or Zeek"),
    ("emm", "an EMM"),
]

# The phrases that mean "a stock host records this".  The map uses these in the
# `Out of the box` column and nowhere else, which is what makes a substring
# test honest here.
DEFAULT_ON = ("yes", "4688 on by default")


def _rows(text: str) -> List[Dict[str, str]]:
    """Every table row in the map that names a rule, as a dict of its cells.

    The map is markdown and the tables have five columns; the header row is
    skipped and so is every row without a `Rule` cell naming a `.yml`.  The
    parser is deliberately narrow: it reads the one column this module needs
    and leaves the prose where it is.
    """
    rows: List[Dict[str, str]] = []
    header: Optional[List[str]] = None
    for line in text.splitlines():
        if not line.strip().startswith("|"):
            header = None
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if all(set(c) <= set("-: ") for c in cells):
            continue                                    # the separator row
        if "Rule" in cells:
            header = cells
            continue
        if header is None:
            continue
        row = dict(zip(header, cells))
        rule = row.get("Rule", "")
        if not rule or "`" not in rule:
            continue
        rows.append(row)
    return rows


def _rule_names(cell: str) -> List[str]:
    """The rule files a `Rule` cell names, without the extension."""
    return [os.path.splitext(name)[0] for name in re.findall(r"`([^`]+\.yml)`", cell)]


def _classification(oob: str) -> Dict[str, Any]:
    """What the `Out of the box` cell says, as a state and the reasons."""
    low = oob.lower()
    if any(word in low for word in ("nothing", "not on the host")):
        return {"state": "not-on-host", "needs": [], "text": oob}
    needs = [label for token, label in NEEDS if token in low]
    if any(word in low for word in DEFAULT_ON) and not needs:
        return {"state": "ready", "needs": [], "text": oob}
    if needs:
        # "Sysmon only, not enabled by default" is a setting; "EDR only" is a
        # product.  The page separates them because the fix is different.
        state = "needs-product" if any(n in ("an EDR", "an EMM") for n in needs) else "needs-setting"
        return {"state": state, "needs": needs, "text": oob}
    if "only" in low or "not enabled" in low or "needs" in low:
        return {"state": "needs-setting", "needs": [], "text": oob}
    return {"state": "unknown", "needs": [], "text": oob}


def _logsource(path: str) -> Dict[str, str]:
    """The logsource of one rule, read the same way `exposure` reads a header."""
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        return {}
    block = re.search(r"^logsource:\n((?:^[ \t]+\S.*\n)+)", text, re.MULTILINE)
    if not block:
        return {}
    out = {}
    for line in block.group(1).splitlines():
        key, _, value = line.strip().partition(":")
        if key and value:
            out[key.strip()] = value.strip()
    return out


def _rules_on_disk() -> List[str]:
    if not os.path.isdir(SIGMA):
        return []
    return sorted(os.path.splitext(f)[0] for f in os.listdir(SIGMA)
                  if f.endswith(".yml"))


def _family_match(rule: str, family: str) -> bool:
    """`umbra_persistence_*` covers `umbra_persistence_run_key` and no more."""
    if not family.endswith("*"):
        return rule == family
    return rule.startswith(family.rstrip("*"))


def report() -> Dict[str, Any]:
    """Every rule, against the telemetry map, with a verdict per rule."""
    try:
        with open(MAP, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        return {"available": False, "reason": str(exc), "rows": [],
                "sentence": "the telemetry map could not be read"}

    mapped: Dict[str, List[Dict[str, Any]]] = {}
    for row in _rows(text):
        classification = _classification(row.get("Out of the box", ""))
        for name in _rule_names(row.get("Rule", "")):
            mapped.setdefault(name, []).append({
                "trace": row.get("Trace", ""),
                "source": row.get("Source", ""),
                "field": row.get("Field to look at", ""),
                **classification,
            })

    out: List[Dict[str, Any]] = []
    for rule in _rules_on_disk():
        # a family rule in the map (`umbra_persistence_*`) is matched to its
        # members, which is how the map is written and how the pack is laid out
        rows: List[Dict[str, Any]] = []
        exact = mapped.get(rule)
        if exact:
            rows = list(exact)
        else:
            for family, entries in mapped.items():
                if _family_match(rule, family):
                    rows.extend(entries)
        logsource = _logsource(os.path.join(SIGMA, rule + ".yml"))
        states = {r["state"] for r in rows}
        if not rows:
            state = "unknown"
        elif "ready" in states:
            # one trace a stock host records is enough to make the rule fire,
            # even if the other traces in it need a setting
            state = "ready"
        elif "needs-product" in states:
            state = "needs-product"
        elif "needs-setting" in states:
            state = "needs-setting"
        elif "not-on-host" in states:
            state = "not-on-host"
        else:
            state = "unknown"
        out.append({
            "rule": rule,
            "logsource": ", ".join(f"{k}={v}" for k, v in logsource.items()),
            "category": logsource.get("category", ""),
            "product": logsource.get("product", ""),
            "state": state,
            "traces": rows,
            "needs": sorted({n for r in rows for n in r["needs"]}),
        })

    counts: Dict[str, int] = {}
    for row in out:
        counts[row["state"]] = counts.get(row["state"], 0) + 1
    return {
        "available": True,
        "rows": out,
        "counts": counts,
        "total": len(out),
        "sentence": _sentence(counts, len(out)),
    }


def _sentence(counts: Dict[str, int], total: int) -> str:
    if not total:
        return "the pack has no rules"
    ready = counts.get("ready", 0)
    setting = counts.get("needs-setting", 0)
    product = counts.get("needs-product", 0)
    unknown = counts.get("unknown", 0)
    head = (f"{total} rule(s). {ready} fire on a stock host as the map describes one; "
            f"{setting} need a setting switched on first, and {product} need a product "
            f"this deployment may not run.")
    if unknown:
        head += (f" {unknown} are not in the telemetry map at all -- nobody has reasoned "
                 f"about where they read from, which is not the same as ready.")
    return head
