"""Which host should take this call, and why in one sentence.

An operator with two hosts and a task to run picks one, and the reasons are
real: one is asleep for the next four seconds, one is already busy, one is on a
different platform and will refuse the kind, one has been up for six thousand
seconds so a shell on it is a shell on a machine somebody is watching.  None of
that is on any page the console had.  The agent table shows the fields; it does
not rank them, and ranking is the whole job.

So this module ranks.  It takes the fleet, the kind to run, and what the console
already knows about each host, and produces a score with its reasons attached --
every deduction named, every bonus named, nothing hidden in a weighted sum
nobody can argue with.

The weights are deliberately coarse.  A score of 87.5 would be a number nobody
can act on; "this one, because it is awake, idle and has the kind" is a sentence
an operator can disagree with, which is the point.  When two hosts tie, the page
says so rather than inventing a tiebreak.

What is *not* a reason here: which host is more interesting.  An operator may
want the quiet host or the loud one, and the console does not know which.  It
ranks on readiness -- can this call land right now -- and says that is what it
is doing.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from umbra_console import capabilities as _capabilities

# What each fact costs.  Deductions are negative, bonuses positive, and the
# numbers are small on purpose: the ordering is what matters and a 40-point
# deduction would drown out every other reason.
READY = 0


def _score(agent: Dict[str, Any], kind: str) -> Dict[str, Any]:
    """One host against one kind: a score, and every reason for it."""
    caps = set(_capabilities.caps_of(agent))
    reasons: List[Dict[str, Any]] = []
    score = 50                                   # every host starts even

    def note(delta: int, why: str) -> None:
        nonlocal score
        score += delta
        reasons.append({"delta": delta, "why": why})

    state = str(agent.get("state") or "").lower()
    if state in ("online", "alive"):
        note(+20, "the beacon is online")
    else:
        note(-40, f"the beacon is {state or 'in an unknown state'}, so nothing lands now")

    busy = agent.get("busy")
    if isinstance(busy, (int, float)) and busy > 0:
        note(-25, f"it has {busy} task(s) in flight")
    else:
        note(+10, "it has nothing in flight")

    sleep = agent.get("sleep")
    if isinstance(sleep, (int, float)):
        if sleep <= 5:
            note(+8, f"it checks in every {sleep}s")
        elif sleep <= 30:
            note(0, f"it checks in every {sleep}s")
        else:
            note(-15, f"it checks in only every {sleep}s, so a call waits")

    if state in ("online", "alive"):
        if kind in caps:
            note(+25, f"its build implements {kind}")
        else:
            note(-50, f"its build does not implement {kind}")

    if agent.get("panicked"):
        note(-30, "the beacon reported a panic")

    uptime = agent.get("uptime")
    if isinstance(uptime, (int, float)) and uptime >= 0:
        # not a quality signal either way: a fresh beacon may not have loaded
        # everything, an old one has been running long enough to be noticed.
        # It is reported as context and moved by a token amount.
        if uptime < 60:
            note(-5, f"it has only been up {int(uptime)}s, so its build may not be warm")
        elif uptime > 86400:
            note(-5, f"it has been up {int(uptime // 3600)}h, long enough for someone to notice")

    return {
        "agent": str(agent.get("id") or ""),
        "host": str(agent.get("host") or ""),
        "os": str(agent.get("os") or ""),
        "state": state,
        "score": max(0, min(100, score)),
        "raw": score,
        "can": kind in caps,
        "reasons": reasons,
    }


def rank(agents: List[Dict[str, Any]], kind: str) -> Dict[str, Any]:
    """The fleet, ordered for one kind, with the winner's sentence.

    A tie is reported as a tie.  Inventing a tiebreak -- the alphabet, the
    newest -- would hide the fact that the console has no reason to prefer one,
    and an operator who reads "h1 and h2 are equally ready" learns something
    that "h1" hides.
    """
    scored = [_score(agent, kind) for agent in agents]
    # Capable hosts first, then readiness: the list has to agree with the
    # sentence above it, or the operator reads a name at the top that the
    # console just declined to pick.
    scored.sort(key=lambda s: (not s["can"], -s["score"], s["agent"]))
    if not scored:
        return {"kind": kind, "rows": [], "best": [], "tied": False,
                "sentence": "no host is connected, so nothing can take this call"}
    # A host that cannot run the kind is never chosen, whatever its score.
    # The first version ranked on the total alone and picked an online host
    # without the kind over an offline one with it -- a score that answers
    # "how ready is this host" when the question was "who can take this call".
    # Readiness breaks ties among the capable; it does not create them.
    capable = [s for s in scored if s["can"]]
    top = max((s["score"] for s in capable), default=0)
    best = [s["agent"] for s in capable if s["score"] == top]
    if not capable:
        return {
            "kind": kind, "rows": scored, "best": [], "tied": False,
            "sentence": (f"none of the {len(scored)} connected host(s) implements {kind}: "
                         f"this is the build, not the choice"),
        }
    if len(best) > 1:
        verdict = (f"{' and '.join(best)} are equally ready for {kind}; the console has no "
                   f"reason to prefer one")
    else:
        verdict = f"{best[0]} is the best host for {kind}"
        winner = next(s for s in capable if s["agent"] == best[0])
        top_reasons = [r["why"] for r in winner["reasons"] if r["delta"] > 0][:3]
        if top_reasons:
            verdict += ": " + ", ".join(top_reasons)
    return {"kind": kind, "rows": scored, "best": best, "tied": len(best) > 1,
            "sentence": verdict}


def kinds_for(agents: List[Dict[str, Any]], kinds: List[str]) -> Dict[str, Any]:
    """Which kinds *some* host can take, and which none can.

    This is the picker's front page: a kind that no host implements is not a
    choice, and a kind every host implements needs no choice.  The ones in
    between are the calls where ranking is worth doing.
    """
    per: Dict[str, List[str]] = {}
    for agent in agents:
        for kind in _capabilities.caps_of(agent):
            per.setdefault(kind, []).append(str(agent.get("id") or ""))
    named = [k for k in kinds if k in per]
    split = [k for k in named if len(per[k]) < len(agents)]
    return {
        "agents": len(agents),
        "some": sorted(split),
        "every": sorted(k for k in named if len(per[k]) == len(agents) and len(agents) > 0),
        "none": sorted(k for k in kinds if k not in per),
        "sentence": (
            f"{len(agents)} host(s). {len(split)} kind(s) only some of them can take -- "
            f"the calls where picking a host changes the answer."
            if agents else "no host is connected"
        ),
    }
