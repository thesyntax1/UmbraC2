"""What a host can do and nobody would see.

Two facts the console now knows separately:

  * what a beacon can do (`caps`, shown on `Capabilities`);
  * what the detection pack can see (the coverage table, shown on `Exposure`).

Put together they answer a third question, and it is the one that decides how
much a deployment is actually protecting: **which of this host's capabilities
are invisible?** A kind that is both available and silent is not a gap in the
pack in the abstract -- it is a thing this specific host can do right now that
no rule will notice. A kind that is silent but unavailable is somebody else's
problem; a kind that is covered but unavailable is not a risk today.

The intersection is the finding, and the report is deliberately phrased that
way. Generic coverage numbers ("42 of 108 kinds are blind") are true and do not
move anybody; "this host can run 42 things and none of them leaves a trace" is
the sentence a detection lead can act on, and it changes when the fleet does.

The join is on the task kind, for the reason `exposure.py` records: the pack
classifies kinds, and `caps` names kinds. Nothing here re-decides a verdict --
it reads both tables and intersects them.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List

from umbra_console import capabilities as _capabilities
from umbra_console import exposure as _exposure

# The order matters: a page reading this list is reading it worst-first.
SILENT = ("blind", "unclassified")


def _silent(verdict: str) -> bool:
    return verdict in SILENT


def host(agent: Dict[str, Any], kinds: Iterable[str]) -> Dict[str, Any]:
    """One host: what it can do, split by whether anybody would see it.

    Four buckets, and the first is the finding:

      silent      available here, and nothing records the act
      covered     available here, and a rule fires on it (partial included:
                  a fragment of evidence is still evidence)
      unavailable the pack knows about it and this host cannot do it
      outside     the protocol does not name it -- only reachable through a
                  raw `rpc` call, so it cannot be scored and is listed apart
    """
    named = [str(k) for k in kinds]
    caps = set(_capabilities.caps_of(agent))
    silent: List[str] = []
    covered: List[str] = []
    unavailable: List[str] = []
    for kind in named:
        row = _exposure.for_kind(kind)
        verdict = row["verdict"] if row else "unclassified"
        if kind not in caps:
            unavailable.append(kind)
        elif _silent(verdict):
            silent.append(kind)
        else:
            covered.append(kind)
    # a capability the protocol does not name is the fifth case: the host
    # reports it and this console cannot say what watches it, which is a
    # different sentence from "nothing watches it"
    outside = sorted(caps - set(named))
    available = len(silent) + len(covered)
    return {
        "agent": str(agent.get("id") or ""),
        "host": str(agent.get("host") or ""),
        "state": str(agent.get("state") or ""),
        "caps": len(caps),
        "available": available,
        "silent": sorted(silent),
        "covered": sorted(covered),
        "unavailable": len(unavailable),
        "outside": outside,
        "silent_pct": round(100.0 * len(silent) / available, 1) if available else 0.0,
    }


def fleet(agents: List[Dict[str, Any]], kinds: Iterable[str]) -> Dict[str, Any]:
    """The whole fleet, and the kinds that are silent on *every* host.

    "Silent on every host that has it" is the strongest form of the finding:
    there is no host in this engagement where that act would be recorded, so a
    deployment cannot claim the pack covers it by pointing at another machine.
    """
    named = [str(k) for k in kinds]
    hosts = [host(agent, named) for agent in agents]
    total = len(hosts)

    everywhere: Dict[str, List[str]] = {}
    for row in hosts:
        for kind in row["silent"]:
            everywhere.setdefault(kind, []).append(row["agent"])
    # a kind silent on one host but covered-on-another is not the same finding,
    # so the fleet list keeps both: `silent_everywhere` is the strong claim
    holders: Dict[str, List[str]] = {}
    for agent in agents:
        for kind in _capabilities.caps_of(agent):
            holders.setdefault(kind, []).append(str(agent.get("id") or ""))
    silent_everywhere = sorted(
        kind for kind, owners in everywhere.items()
        if len(owners) == len(holders.get(kind, [])) and owners
    )
    silent_somewhere = sorted(set(everywhere) - set(silent_everywhere))

    silent_total = sum(len(row["silent"]) for row in hosts)
    available_total = sum(row["available"] for row in hosts)
    return {
        "agents": total,
        "kinds": len(named),
        "hosts": hosts,
        "silent_everywhere": silent_everywhere,
        "silent_somewhere": silent_somewhere,
        "counts": {
            "silent": silent_total,
            "covered": sum(len(row["covered"]) for row in hosts),
            "available": available_total,
            "outside": sum(len(row["outside"]) for row in hosts),
            "silent_everywhere": len(silent_everywhere),
        },
        "sentence": _sentence(total, available_total, silent_total, silent_everywhere),
    }


def _sentence(total: int, available: int, silent: int, everywhere: List[str]) -> str:
    if not total:
        return "no host is connected, so nothing is available and nothing is silent"
    if not available:
        return (f"{total} host(s) connected, and not one of them reports a capability "
                f"this console can score")
    head = (f"{total} host(s) report {available} usable capabilities between them, and "
            f"{silent} of those acts leave no evidence the pack can see.")
    if everywhere:
        head += (f" {len(everywhere)} are silent on every host that has them, so no host "
                 f"in this engagement would record them: "
                 f"{', '.join(everywhere[:6])}"
                 + (" …" if len(everywhere) > 6 else "") + ".")
    return head
