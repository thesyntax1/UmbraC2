"""Can this rule actually fire here?  Three axes, one answer.

The console has three separate reports about one rule and each of them is
right on its own:

  * `Deployment fit` -- does the *log source* the rule reads exist on this
    estate (Sysmon, auditd, an EDR)?
  * `The reach of a rule` -- is the rule written for the *platform* the fleet
    actually runs?
  * `The claim wall` -- does the technique the rule tags even exist in the
    server's own ATT&CK table?

A rule can pass one and fail another, and nobody reads three pages to decide
whether a single file in `defense/sigma` is worth its deployment.  So this
module multiplies them: a rule fires here only if its log source is available
**and** its platform is on the fleet **and** -- where it is a correlation --
its members can fire.  Anything else is a rule that parses, renders, passes
lint, deploys, and is silent forever.

The six verdicts, and why each is separate
-------------------------------------------
  **live**           all three hold: this rule can fire on this engagement
  **no sensor**      the platform is right, the log source is not there
  **no host**        the sensor is available, but no host of that platform
                     is connected
  **neither**        both of the above: a rule that cannot fire twice over
  **unbound**        it reads a sensor or a category, so reach does not
                     apply; the answer rests on the sensor alone
  **unchecked**      a source did not answer.  `Deployment fit` says
                     `unknown` when the telemetry map does not mention the
                     rule at all -- and that is not "live", it is "nobody has
                     reasoned about this file"

`unchecked` is the one that matters most, because it is the answer a
deployment gets away with ignoring: a rule nobody classified shows as fine in
every table that only draws the two known states.

What this is not
----------------
It is not a prediction of detection.  `live` means the pieces a rule needs are
in place -- the log exists, the platform is there, the file renders to four
targets -- and says nothing about whether the traffic the rule describes will
happen.  The sentence the page draws says exactly that, because a number that
reads as "80% detection" when it means "80% of files are deployable" is the
kind of metric this repository keeps refusing to print.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from umbra_console import deployment as _deployment
from umbra_console import reach as _reach

# How much of a deployment a verdict represents, for sorting and for the
# sentence: worst first, because a page a person reads top-down has to start
# with the thing that is broken.
SEVERITY = {
    "neither": 0,
    "no sensor": 1,
    "no host": 2,
    "unchecked": 3,
    "unbound": 4,
    "live": 5,
}


def _correlations() -> List[Dict[str, Any]]:
    """The pack's correlation rules, read through `pack.py`."""
    from umbra_console import pack as _pack
    return [r for r in _pack.rules()["sigma"] if r.get("kind") == "correlation"]


def verdict(deployment_state: str, reach_row: Optional[Dict[str, Any]]) -> str:
    """The three axes, in one word.

    The order of the questions is the order they cost to answer: a rule whose
    platform is missing on this fleet cannot fire whatever its sensor says, and
    a rule whose sensor is missing cannot fire even on the right platform.
    """
    if deployment_state in ("unknown", "") or deployment_state is None:
        return "unchecked"
    bound = bool(reach_row and reach_row.get("bound"))
    reaches = bool(reach_row and reach_row.get("reaches"))
    sensor_ok = deployment_state == "ready"

    if not bound:
        # a sensor rule or a category rule: reach cannot rule it out, so the
        # answer is the sensor's alone
        return "unbound" if sensor_ok else "no sensor"
    if not reaches and not sensor_ok:
        return "neither"
    if not reaches:
        return "no host"
    if not sensor_ok:
        return "no sensor"
    return "live"


def report(agents: Optional[List[Dict[str, Any]]] = None,
           deployment_report: Optional[Dict[str, Any]] = None,
           reach_report: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Every rule, on all three axes, with one verdict."""
    if deployment_report is None:
        deployment_report = _deployment.report()
    if reach_report is None:
        reach_report = _reach.report(agents)

    reach_by_rule = {str(r["rule"]): r for r in reach_report["rows"]}
    dep_by_rule = {str(d["rule"]): d for d in deployment_report["rows"]}

    # A correlation has no logsource of its own: Sigma's correlation schema
    # leaves it without one.  So `Deployment fit` says `unknown` about it, and
    # taking that at face value would report the strongest rule in the pack as
    # "nobody has looked" when every member was measured.  The honest answer is
    # the *worst* of its members: a chain of three fires no more often than the
    # weakest link, and `unchecked` among the members makes the chain unchecked.
    for rule in _correlations():
        if str(rule.get("name")) in dep_by_rule:
            continue
        members = [str(x) for x in (rule.get("correlation") or {}).get("rules") or []]
        states = [dep_by_rule[m]["state"] for m in members if m in dep_by_rule]
        if not states:
            continue
        if "unknown" in states:
            derived = "unknown"
        elif "ready" in states:
            derived = "ready" if all(s == "ready" for s in states) else \
                next(s for s in states if s != "ready")
        else:
            derived = states[0]
        dep_by_rule[str(rule["name"])] = {
            "rule": str(rule["name"]), "state": derived,
            "needs": sorted({n for m in members if m in dep_by_rule
                             for n in (dep_by_rule[m].get("needs") or [])}),
            "derived_from": members,
        }

    rows: List[Dict[str, Any]] = []
    for dep in list(deployment_report["rows"]) + [
            d for name, d in dep_by_rule.items()
            if name not in {str(r["rule"]) for r in deployment_report["rows"]}]:
        name = str(dep.get("rule") or "")
        reach_row = reach_by_rule.get(name)
        state = verdict(str(dep.get("state") or ""), reach_row)
        rows.append({
            "rule": name,
            "verdict": state,
            "deployment": str(dep.get("state") or ""),
            "needs": dep.get("needs") or [],
            "bound": bool(reach_row and reach_row.get("bound")),
            "platforms": (reach_row or {}).get("platforms") or [],
            "hosts": len((reach_row or {}).get("reaches") or []),
            "why": _why(state, dep, reach_row),
        })

    # a rule in the reach table but not in the deployment table is a file the
    # telemetry map has never heard of: `unchecked` again, and named
    deployment_names = {r["rule"] for r in rows}
    for row in reach_report["rows"]:
        if row["rule"] in deployment_names:
            continue
        rows.append({
            "rule": row["rule"], "verdict": "unchecked",
            "deployment": "unknown", "needs": [],
            "bound": row["bound"], "platforms": row["platforms"],
            "hosts": len(row["reaches"]),
            "why": "the telemetry map does not mention this rule, so nothing "
                   "has reason to expect it to fire",
        })

    rows.sort(key=lambda r: (SEVERITY.get(r["verdict"], 9), r["rule"]))
    counts: Dict[str, int] = {}
    for row in rows:
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
    live = [r["rule"] for r in rows if r["verdict"] == "live"]
    return {
        "rows": rows,
        "counts": counts,
        "total": len(rows),
        "live": live,
        "hosts": len(reach_report.get("hosts") or []),
        "platforms": reach_report.get("platforms") or [],
        "sentence": _sentence(rows, counts, live, reach_report),
    }


def _why(state: str, dep: Dict[str, Any],
         reach_row: Optional[Dict[str, Any]]) -> str:
    needs = ", ".join(dep.get("needs") or []) or "its log source"
    platforms = ", ".join((reach_row or {}).get("platforms") or [])
    if state == "live":
        return "the log source is there and a host of its platform is connected"
    if state == "no sensor":
        return f"no host here records what it reads: it needs {needs}"
    if state == "no host":
        return f"it needs no setting, and no host on {platforms or 'its platform'} is connected"
    if state == "neither":
        return (f"it is written for {platforms or 'a platform this fleet lacks'} and it "
                f"needs {needs}: both are missing here")
    if state == "unchecked":
        return ("the telemetry map does not mention this rule, so nobody has "
                "said whether its source exists")
    if state == "unbound":
        return f"it reads a sensor rather than an endpoint, and needs {needs}"
    return ""


def _sentence(rows: List[Dict[str, Any]], counts: Dict[str, int],
              live: List[str],
              reach_report: Dict[str, Any]) -> str:
    if not rows:
        return "there are no rules to judge"
    hosts = len(reach_report.get("hosts") or [])
    platforms = ", ".join(reach_report.get("platforms") or []) or "no named platform"
    head = (f"{len(rows)} rule(s) against {hosts} host(s) on {platforms}. "
            f"{len(live)} can fire here today, and {len(rows) - len(live)} cannot.")
    dead = counts.get("neither", 0) + counts.get("no sensor", 0) + counts.get("no host", 0)
    if dead:
        head += (f" {dead} of them parse, render, pass lint and deploy exactly as "
                 f"written, and never fire -- no error anywhere.")
    if counts.get("unchecked"):
        head += (f" {counts['unchecked']} are unchecked: the telemetry map does not "
                 f"name them, and \"nobody said it is broken\" is not the same as "
                 f"\"it works\".")
    return head
