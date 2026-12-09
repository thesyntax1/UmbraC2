"""Which rules can reach which hosts, from the platforms both sides name.

`Deployment fit` asks whether a rule's *log source* exists -- Sysmon, auditd,
an EDR.  That is one axis and it is not the one that decides first: a rule
whose logsource is perfectly available still never fires on a host of the
wrong platform, and the pair is what makes a rule reachable.

The two sides already speak the same vocabulary and nobody had joined them:

  * a Sigma rule names `logsource: product` -- `windows`, `linux`, `zeek`,
    `android`.  A rule about a Run key is `product: windows` because a Run key
    is a Windows object;
  * every beacon reports `os` at hello (`linux`, `windows`, `macos`,
    `android`), and the console draws it in the inventory.

So: a rule reaches a host when the host's platform is the one its logsource
names.  A rule with no product (`category: network_connection` alone, or a
Zeek rule, which reads a *sensor* and not an endpoint) is not platform-bound
at all -- it reaches a host only through what the host's traffic touches, and
saying "it reaches everything" would be as wrong as saying it reaches
nothing.  Those are kept in a class of their own and named.

What this answers that nothing else did
---------------------------------------
`Blind spots` intersects capability with coverage, kind by kind.  It never
asks whether the *rule* could be deployed onto the host it is meant to watch,
so a fleet of Linux hosts showed an Android rule and a Run-key rule as if they
were live detection.  They are not: they are rules for machines this
engagement does not have, and the honest count of "rules watching this fleet"
is smaller than the number of files in `defense/sigma`.

A rule that reaches no host in the fleet is not a bad rule -- it is a rule
for another engagement.  The page reports it under `elsewhere`, because a
deployment that carries it is carrying weight for nothing, and a reader who
sees the list can decide whether that weight is deliberate.

The platform names are compared lower-cased and exactly: no fuzzy matching,
because `win` and `windows` being "close enough" is how a rule for the wrong
platform gets counted as live.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from umbra_console import deployment as _deployment
from umbra_console import pack as _pack

# A rule whose logsource names one of these reads a *sensor* -- a network tap,
# an EDR feed -- rather than an endpoint's own log.  Such a rule is not bound
# to one platform; it is bound to whether the traffic passes the sensor, which
# is a different question and is not answered here.
SENSOR_PRODUCTS = ("zeek", "suricata", "panw", "paloaltonetworks", "fortinet",
                   "cisco", "aws", "azure", "gcp", "okta", "m365", "office365")

# The platform names the implants report in `os`, normalised.  `macos` is what
# the Rust beacon sends; a deployment might say `darwin`, so both are accepted
# -- but nothing else is, because a guess is worse than an "unknown".
PLATFORM_ALIASES = {
    "macos": "macos", "darwin": "macos", "osx": "macos",
    "windows": "windows", "win": "windows",
    "linux": "linux",
    "android": "android",
}


def _platform(value: str) -> str:
    """The canonical platform, or the string itself when it is not one."""
    return PLATFORM_ALIASES.get(str(value or "").strip().lower(), "")


def _rule_platform(rule: Dict[str, Any]) -> Dict[str, Any]:
    """What platform a rule is bound to, and whether it is bound at all."""
    logsource = rule.get("logsource") or {}
    product = str(logsource.get("product") or "").strip().lower()
    if product in SENSOR_PRODUCTS:
        return {"platform": "", "bound": False, "reason": "sensor",
                "product": product}
    if not product:
        # no product and no sensor: the rule is written against a category
        # (a port, a connection) and applies wherever that category is read
        return {"platform": "", "bound": False, "reason": "no product",
                "product": ""}
    canonical = _platform(product)
    if not canonical:
        # a product this module has never heard of is reported, not assumed
        return {"platform": "", "bound": False, "reason": f"unknown product {product!r}",
                "product": product}
    return {"platform": canonical, "bound": True, "reason": "logsource",
            "product": product}


def report(agents: Optional[List[Dict[str, Any]]] = None,
           rules: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Every rule against the platforms the fleet actually has."""
    if rules is None:
        rules = _pack.rules()["sigma"]
    if agents is None:
        agents = []

    hosts = [{"agent": str(a.get("id") or ""),
              "os": str(a.get("os") or ""),
              "platform": _platform(a.get("os") or ""),
              "state": str(a.get("state") or "")}
             for a in agents]
    fleet_platforms = sorted({h["platform"] for h in hosts if h["platform"]})
    unknown_hosts = [h["agent"] for h in hosts if not h["platform"]]

    rows: List[Dict[str, Any]] = []
    for rule in rules:
        name = str(rule.get("name") or "")
        if rule.get("kind") == "correlation":
            # a correlation has no logsource of its own: it inherits the reach
            # of its members, and the intersection is what has to be true for
            # the sequence to fire at all
            members = [str(x) for x in (rule.get("correlation") or {}).get("rules") or []]
            member_rows = [r for r in rows if r["rule"] in members]
            platforms = sorted({r["platforms"][0] for r in member_rows
                                if r["bound"] and len(r["platforms"]) == 1})
            rows.append({
                "rule": name, "kind": "correlation", "bound": bool(platforms),
                "platforms": platforms, "product": "",
                "reaches": [], "elsewhere": [],
                "why": ("inherits its members' platform: " + ", ".join(members)
                        if platforms else
                        "its members do not agree on a platform"),
            })
            continue
        platform = _rule_platform(rule)
        reaches = [h["agent"] for h in hosts
                   if not platform["bound"] or h["platform"] == platform["platform"]]
        rows.append({
            "rule": name,
            "kind": "single",
            "bound": platform["bound"],
            "platforms": [platform["platform"]] if platform["bound"] else [],
            "product": platform["product"],
            "reaches": reaches,
            "elsewhere": [] if platform["bound"] else [],
            "why": platform["reason"],
        })

    # after the correlation rows exist, compute what each one reaches
    by_name = {r["rule"]: r for r in rows}
    for row in rows:
        if row["kind"] != "correlation":
            continue
        reaches: Optional[set] = None
        member_rows = [by_name[m] for m in _members(rules, row["rule"]) if m in by_name]
        if member_rows:
            sets = [set(r["reaches"]) for r in member_rows if r["bound"]]
            if sets:
                reaches = set.intersection(*sets)
        row["reaches"] = sorted(reaches or [])

    reachable = [r for r in rows if r["reaches"]]
    elsewhere = [r for r in rows if not r["reaches"]]
    unbound = [r for r in rows if not r["bound"] and r["kind"] == "single"]

    return {
        "hosts": hosts,
        "platforms": fleet_platforms,
        "unknown_hosts": unknown_hosts,
        "rows": rows,
        "counts": {"rules": len(rows), "reachable": len(reachable),
                   "elsewhere": len(elsewhere), "unbound": len(unbound),
                   "hosts": len(hosts)},
        "elsewhere": [{"rule": r["rule"], "platforms": r["platforms"],
                       "why": r["why"]} for r in elsewhere],
        "sentence": _sentence(hosts, fleet_platforms, rows, reachable, elsewhere),
    }


def _members(rules: Iterable[Dict[str, Any]], name: str) -> List[str]:
    for rule in rules:
        if str(rule.get("name")) == name:
            return [str(x) for x in (rule.get("correlation") or {}).get("rules") or []]
    return []


def _sentence(hosts: List[Dict[str, Any]], platforms: List[str],
              rows: List[Dict[str, Any]], reachable: List[Dict[str, Any]],
              elsewhere: List[Dict[str, Any]]) -> str:
    if not hosts:
        return ("no host is connected, so there is no fleet to measure the rules "
                "against -- the rule count is not a coverage number")
    fleet = ("Linux" if platforms == ["linux"] else
             ", ".join(platforms) if platforms else "a platform the beacons did not name")
    head = (f"{len(hosts)} host(s) on {fleet}. {len(reachable)} of {len(rows)} "
            f"rule(s) can reach at least one of them.")
    if elsewhere:
        named = ", ".join(r["rule"] for r in elsewhere[:4])
        more = "" if len(elsewhere) <= 4 else f" and {len(elsewhere) - 4} more"
        head += (f" {len(elsewhere)} reach none of them -- {named}{more} -- "
                 f"which is a rule for another engagement, not a rule watching "
                 f"this one.")
    return head
