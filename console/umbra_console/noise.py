"""What one call costs in noise: the rules it would light up, counted.

`Exposure` answers "will anything see this kind?" with a verdict.  `Blind
spots` intersects that with the fleet.  Neither answers the question an
operator weighs before a run -- **how loud is this, and where** -- and the
verdict alone cannot answer it, for two reasons:

  * a verdict is a *class* ("covered"), while the noise is a *count*.
    `umbra_persistence_*` is three rules on two platforms; `inject` is one.
    Both are "covered", and they do not cost the same.
  * the rules are not all on the same sensor.  A Sysmon rule is loud on every
    host that runs Sysmon and silent on the ones that do not, so the same call
    has a different price in each deployment.  The deployment table already
    knows which rule can fire where (`deployment.fit`), and nobody had joined
    it to the noise.

This module joins them.  For one kind it reports the rules that would fire,
each with the sensor it reads and whether that sensor is actually present --
and sums the ones that are into a price with a name, so the operator reads
"loud" or "quiet" rather than a verdict word that means something else.

What the price is *not*
-----------------------
It is not a probability of detection and there is no arithmetic that would
make it one: a rule firing depends on the traffic, the filters and the host.
It is a count of independent alarms the engagement has reason to expect, on
the sensors this deployment says exist, and it is labelled as exactly that.
A rule whose sensor is missing is counted *separately* (`dark`) and not
folded into the price, because a rule reading Sysmon 10 on a host without
Sysmon does not make a call quiet -- it makes the call invisible to that
rule, which is the finding `Deployment fit` already draws and this page must
not average away.

The two decisions, written down because they are the kind a reader will
disagree with
------------------------------------------------------------------------
  * a wildcard rule name (`umbra_persistence_*`) is expanded against the
    rules actually in the pack, not counted as one.  Otherwise the loudest
    family in the pack reads as a single rule.
  * a rule that names the kind in its *kinds* column but whose sensor is
    missing still counts as a rule that would fire -- it just counts as
    `dark`.  A call is never "quiet" because nothing could see it.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from umbra_console import deployment as _deployment
from umbra_console import exposure as _exposure

# The names the price carries.  A verdict says what a rule can do; a name says
# what the operator should plan for, and the two vocabularies are kept apart
# on purpose so a page never prints "covered" where a person expects "loud".
PRICES = (
    (0, "silent", "nothing in the pack fires"),
    (1, "quiet", "one rule, one sensor"),
    (2, "audible", "two rules on different sensors"),
    (3, "loud", "three or four rules at once"),
)
LOUDEST = 5


def _price(count: int) -> Dict[str, str]:
    name, why = PRICES[-1][1], PRICES[-1][2]
    for threshold, label, reason in PRICES:
        if count >= threshold:
            name, why = label, reason
    return {"name": name if count < LOUDEST else "deafening", "why": why}


def _expand(rule_name: str, known: Iterable[str]) -> List[str]:
    """`umbra_persistence_*` -> the rules in the pack that match it."""
    known = list(known)
    if "*" not in rule_name:
        return [rule_name] if rule_name in known else [rule_name]
    prefix = rule_name.split("*")[0]
    suffix = rule_name.split("*")[-1]
    hits = [n for n in known if n.startswith(prefix) and n.endswith(suffix)]
    return hits or [rule_name]


def _sensors(deployment_report: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Rule -> what the deployment table says about it, keyed by rule name."""
    if not deployment_report:
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for row in deployment_report.get("rows") or []:
        out[str(row.get("rule") or "")] = row
    return out


def kind_prices(kinds: Iterable[str],
                deployment_report: Optional[Dict[str, Any]] = None,
                known_rules: Optional[Iterable[str]] = None
                ) -> List[Dict[str, Any]]:
    """One row per kind: the rules, their sensors, and the price."""
    sensors = _sensors(deployment_report)
    known = list(known_rules or sensors.keys())
    rows: List[Dict[str, Any]] = []
    for kind in kinds:
        found = _exposure.for_kind(kind) or {}
        names = _expand(str(found.get("rule") or ""), known) if found.get("rule") else []
        rules: List[Dict[str, Any]] = []
        for name in names:
            sensor = sensors.get(name) or {}
            rules.append({
                "rule": name,
                "state": str(sensor.get("state") or "unknown"),
                "needs": sensor.get("needs") or [],
                "live": str(sensor.get("state") or "") == "ready",
            })
        live = [r for r in rules if r["live"]]
        dark = [r for r in rules if not r["live"]]
        price = _price(len(live)) if rules else {"name": "silent",
                                                 "why": "no rule names this kind"}
        rows.append({
            "kind": str(kind),
            "verdict": str(found.get("verdict") or "unclassified"),
            "source": str(found.get("source") or ""),
            "rules": rules,
            "live": len(live),
            "dark": len(dark),
            "price": price["name"],
            "why": price["why"],
            # a call with rules that cannot fire anywhere is a different
            # sentence from a call with no rules at all, and the page says
            # which of the two it is
            "blind_not_silent": bool(rules) and not live,
        })
    return rows


def fleet(kinds: Iterable[str],
          deployment_report: Optional[Dict[str, Any]] = None,
          known_rules: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """The same, summarised: what is loud, what is quiet, what only looks seen."""
    rows = kind_prices(kinds, deployment_report, known_rules)
    counts: Dict[str, int] = {}
    for row in rows:
        counts[row["price"]] = counts.get(row["price"], 0) + 1
    blind_not_silent = [r for r in rows if r["blind_not_silent"]]
    ordered = sorted(rows, key=lambda r: (-r["live"], -r["dark"], r["kind"]))
    return {
        "rows": ordered,
        "counts": counts,
        "total": len(rows),
        "available": bool(deployment_report),
        "loudest": ordered[0] if ordered else None,
        "blind_not_silent": [{"kind": r["kind"], "rules": [x["rule"] for x in r["rules"]],
                              "needs": r["rules"][0]["needs"] if r["rules"] else []}
                             for r in blind_not_silent],
        "sentence": _sentence(rows, counts, deployment_report),
    }


def _sentence(rows: List[Dict[str, Any]], counts: Dict[str, int],
              deployment_report: Optional[Dict[str, Any]]) -> str:
    if not rows:
        return "the protocol names no kinds, so there is no price to quote"
    if not deployment_report:
        return (f"{len(rows)} kind(s) priced by how many rules name them, but the "
                f"deployment did not answer: whether those rules can fire on this "
                f"estate is unknown, so every rule counts as live.")
    silent = counts.get("silent", 0)
    head = (f"{len(rows)} kind(s). {silent} fire nothing at all, "
            f"{sum(v for k, v in counts.items() if k != 'silent')} cost at least "
            f"one alarm")
    loud = [r for r in rows if r["price"] in ("loud", "deafening")]
    if loud:
        head += (f"; the loudest are {', '.join(r['kind'] for r in loud[:4])}, "
                 f"and a run of one is not something to hide in a batch")
    dark = [r for r in rows if r["blind_not_silent"]]
    if dark:
        head += (f". {len(dark)} kind(s) have a rule that cannot fire where it "
                 f"is deployed -- those are invisible, not quiet, and the page "
                 f"names the setting each one needs")
    return head + "."
