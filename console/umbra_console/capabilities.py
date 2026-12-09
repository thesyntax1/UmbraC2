"""What a host can actually do, before a call is sent to it.

A beacon negotiates a capability list at hello, and the team server stores it
per agent.  The console never showed it.  So an operator could pick `inject`
on a Linux host whose beacon has no injection module, watch the form submit,
and read `unknown command 'inject'` -- a refusal that was decided at hello,
minutes or days earlier, and was knowable the whole time.

This module turns those lists into an answer:

  * which task kinds an agent can run, and which it cannot -- the kind, not the
    RPC, because `caps` names task kinds and the coverage table does too;
  * what the *fleet* can do, which is not the same question: a call that is
    available on one host of forty is not a fleet capability, and a page that
    reported the union as "available" would be telling the operator to sweep
    with something most hosts will refuse;
  * and what the gap means: a kind the protocol defines and the beacon does
    not implement is a missing module, while a kind no agent anywhere has is a
    build that predates the feature.

The lists are read from the agents the server reports.  Nothing here decides
what a beacon implements -- that is `CAPS` in the implant, and this module only
reads what came back at hello.

One warning worth writing down: `caps` is what the *beacon* says it can do,
not what the operator is allowed to do with it.  A host whose beacon has
`wipe.run` is a host whose role may still refuse the call, and the role check
is the server's.  Confusing the two produces a page that says "you can wipe
this" to a read-only operator.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional


def _rows(panel: Any) -> List[Dict[str, Any]]:
    """The rows of a panel, whichever shape the caller had."""
    if isinstance(panel, dict):
        return list(panel.get("rows") or [])
    return list(panel or [])


def caps_of(agent: Dict[str, Any]) -> List[str]:
    """The capabilities of one agent, as the server reported them.

    A beacon that negotiated nothing reports an empty list, and that is
    different from an agent whose `caps` key is missing: the first says "this
    build implements nothing it can name", the second says "the server did not
    tell us".  The page has to be able to draw both, so this returns the list
    and `has_caps` separately rather than folding them together.
    """
    caps = agent.get("caps")
    if not isinstance(caps, list):
        return []
    return sorted({str(c) for c in caps if str(c).strip()})


def host_report(agent: Dict[str, Any], kinds: Iterable[str]) -> Dict[str, Any]:
    """One host against the kinds the protocol defines.

    `can` and `cannot` are both sorted: the second is the interesting one,
    because it is the list of calls that will be refused by the beacon and not
    by the operator's role -- a distinction the error message does not make.
    """
    named = [str(k) for k in kinds]
    caps = caps_of(agent)
    have = set(caps)
    can = [k for k in named if k in have]
    cannot = [k for k in named if k not in have]
    return {
        "agent": str(agent.get("id") or ""),
        "host": str(agent.get("host") or ""),
        "state": str(agent.get("state") or ""),
        "os": str(agent.get("os") or ""),
        "transport": str(agent.get("transport") or ""),
        "has_caps": isinstance(agent.get("caps"), list),
        "can": can,
        "cannot": cannot,
        "count": len(can),
        "of": len(named),
        "pct": round(100.0 * len(can) / len(named), 1) if named else 0.0,
    }


def fleet(agents: List[Dict[str, Any]], kinds: Iterable[str]) -> Dict[str, Any]:
    """What the fleet can do, per kind, and what only some hosts can do.

    Three buckets, and the middle one is the reason this exists:

      * `every` -- every host reports it, so a sweep can use it;
      * `some` -- at least one host has it and at least one does not, so a
        sweep will half-fail and the page has to say which hosts;
      * `none` -- no host has it, which is a build that does not implement the
        feature rather than a host that refused it.

    A kind with zero hosts is `none`, not `every`: the empty set contains
    everything and means nothing.
    """
    named = [str(k) for k in kinds]
    hosts = [str(a.get("id") or "") for a in agents]
    total = len(hosts)
    per: Dict[str, Dict[str, Any]] = {}
    for kind in named:
        holders = [a for a in agents if kind in caps_of(a)]
        per[kind] = {
            "kind": kind,
            "holders": [str(a.get("id") or "") for a in holders],
            "count": len(holders),
            "of": total,
        }
    every = [k for k in named if total and per[k]["count"] == total]
    some = [k for k in named if 0 < per[k]["count"] < total]
    none = [k for k in named if per[k]["count"] == 0]
    return {
        "agents": total,
        "kinds": len(named),
        "every": every,
        "some": some,
        "none": none,
        "per_kind": per,
        "counts": {"every": len(every), "some": len(some), "none": len(none)},
        "sentence": (
            f"{total} host(s), {len(named)} kinds. {len(every)} kinds every host can run, "
            f"{len(some)} that only some can, and {len(none)} that no host in the "
            f"fleet has."
            if total else "no hosts are connected, so the fleet can run nothing"
        ),
    }


def reachable(agents: List[Dict[str, Any]], kinds: Iterable[str]) -> Dict[str, Any]:
    """Which kinds a *sweep* can use without half-failing.

    A fan-out to forty hosts with a kind that six of them lack is six refusals
    the operator finds out about after the fact.  This is the list to pick
    from when the answer has to be "all of them or nothing".
    """
    report = fleet(agents, kinds)
    return {
        "safe": report["every"],
        "partial": report["some"],
        "impossible": report["none"],
        "sentence": (
            f"{len(report['every'])} kind(s) can be swept across all {report['agents']} hosts; "
            f"{len(report['some'])} would fail on some of them."
        ),
    }


def explain(kind: str, agents: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Why one kind is or is not available, in the sentence an operator needs.

    The three answers are different problems with different fixes:

      * every host has it -- nothing to explain;
      * some hosts have it -- the fix is to pick a host, and the page names them;
      * no host has it -- the fix is a build, and the page says so instead of
        letting the operator try each host in turn.
    """
    report = fleet(agents, kinds=[kind])
    entry = report["per_kind"][kind]
    hosts = [str(a.get("id") or "") for a in agents]
    if not hosts:
        return {"kind": kind, "state": "no hosts", "with_it": [], "without_it": [],
                "sentence": f"no host is connected, so nothing can run {kind}"}
    if entry["count"] == 0:
        return {"kind": kind, "state": "nobody", "with_it": [], "without_it": hosts,
                "sentence": f"no connected host implements {kind}: this is the build, not the host"}
    if entry["count"] == len(hosts):
        return {"kind": kind, "state": "everyone", "with_it": hosts, "without_it": [],
                "sentence": f"every connected host implements {kind}"}
    without = [h for h in hosts if h not in entry["holders"]]
    return {"kind": kind, "state": "some", "with_it": entry["holders"], "without_it": without,
            "sentence": (f"{entry['count']} of {len(hosts)} hosts implement {kind}; "
                         f"a sweep would be refused by {', '.join(without)}")}
