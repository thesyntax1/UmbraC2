"""What is missing from the engagement, and the call that would fix it.

The console can show every panel the server has, and an operator still has to
hold the shape of an engagement in their head: which hosts have persistence,
which have yielded credentials, which are reachable only through a tunnel, and
what the tripwires are doing.  The panels are facts; the shape is a judgement,
and a judgement made from twenty panels at 3am is a judgement somebody will get
wrong.

This module writes the judgement down as rules that read the same panels the
pages read.  Each rule is a question about the engagement ("does any host have
persistence?"), a state ("nobody does"), and the call that changes it ("persist
--method run-key"), with the evidence it looked at.  Nothing here guesses: a
rule whose panel did not come back is reported as `unchecked`, not as satisfied,
because a plan built on a panel that never loaded is a plan that says "you have
credentials" about a vault nobody could read.

The rules are deliberately about *gaps*, not about order.  A playbook that
said "do A, then B" would be wrong the first time an engagement went sideways,
which is the normal case.  A list of things that are currently missing is true
whenever it is asked, and an operator can read it in any order they like.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional


def _rows(panel: Any) -> List[Dict[str, Any]]:
    if isinstance(panel, dict):
        return list(panel.get("rows") or [])
    return list(panel or [])


def _ok(panel: Any) -> bool:
    """Whether a panel actually loaded.

    A panel that was refused is `{ok: False, error: ...}` and its empty row
    list means *nothing*, which is the opposite of "nothing was found".  Every
    rule below has to tell those apart or the plan lies.
    """
    if isinstance(panel, dict):
        return bool(panel.get("ok", True))
    return True


# A rule is: id, the question, the panel it reads, and a function from the
# panel to a verdict.  `missing` means the engagement lacks something the call
# would add; `done` means it has it; `unchecked` means the panel did not load
# and the console refuses to guess.
RULES: List[Dict[str, Any]] = [
    {
        "id": "persistence",
        "question": "does any host survive a reboot?",
        "reads": "agents",
        "call": "persist",
        "rpc": "task.submit",
        "why": "a beacon with no persistence is a beacon that dies with the process "
               "that started it, and the engagement restarts from the stager",
    },
    {
        "id": "credentials",
        "question": "has anything been captured worth using?",
        "reads": "credentials",
        "call": "creds-list",
        "rpc": "creds.list",
        "why": "everything after foothold needs a credential: lateral movement, "
               "privilege, and the vault that makes the next host cheaper",
    },
    {
        "id": "lateral",
        "question": "is there a second host?",
        "reads": "agents",
        "call": "recon",
        "rpc": "forensics.survey",
        "why": "one host is a foothold, not an engagement; the recon call is what "
               "finds the shares and the sessions that make the second host reachable",
    },
    {
        "id": "reach",
        "question": "is there a way into a network the first host can see?",
        "reads": "pivots",
        "call": "pivot",
        "rpc": "pivot.list",
        "why": "a tunnel is what turns one host into a network; without it the "
               "second network is only visible from the first",
    },
    {
        "id": "tripwires",
        "question": "would the blue team know, and does the operator?",
        "reads": "trips",
        "call": "canary",
        "rpc": "canary.list",
        "why": "the tripwires are the cheapest warning the engagement has, and a "
               "planted canary nobody checks is a canary that fires into a log",
    },
    {
        "id": "baseline",
        "question": "is there a list of paths nothing should have touched?",
        "reads": "baseline",
        "call": "baseline",
        "rpc": "baseline.list",
        "why": "the baseline is how a change on a host becomes a finding instead of "
               "a shrug; it is only worth having if it was taken before the change",
    },
    {
        "id": "cases",
        "question": "is the work written down somewhere it survives?",
        "reads": "cases",
        "call": "case",
        "rpc": "case.list",
        "why": "notes in the operator's head are lost at handover, and handover is "
               "the moment an engagement is most likely to be abandoned quietly",
    },
    {
        "id": "hunt",
        "question": "is the team looking for the indicators it already has?",
        "reads": "hunt",
        "call": "hunt",
        "rpc": "hunt.list",
        "why": "a hunt that was never set up cannot find the same implant on the "
               "hosts the console does not know about yet",
    },
]


def _verdict(rule: Dict[str, Any], panels: Dict[str, Any]) -> Dict[str, Any]:
    """One rule against the panels, with the evidence it saw."""
    panel = panels.get(rule["reads"])
    if panel is None:
        return {"state": "unchecked", "evidence": "the panel was not read",
                "detail": ""}
    if not _ok(panel):
        return {"state": "unchecked",
                "evidence": f"the panel was refused: {str(panel.get('error') or '')[:120]}",
                "detail": ""}
    rows = _rows(panel)
    if rule["id"] == "persistence":
        # the agents row carries the persistence state; a host with an entry
        # is a host that survives
        holding = [r for r in rows if str(r.get("persist") or "").lower() in
                   ("true", "installed", "yes", "1") or r.get("persistence")]
        if holding:
            return {"state": "done", "evidence": f"{len(holding)} host(s) carry an entry",
                    "detail": ", ".join(str(r.get("id")) for r in holding[:5])}
        return {"state": "missing", "evidence": f"{len(rows)} host(s), none with an entry",
                "detail": ""}
    if rule["id"] == "lateral":
        if len(rows) >= 2:
            return {"state": "done", "evidence": f"{len(rows)} host(s) reachable",
                    "detail": ", ".join(str(r.get("id")) for r in rows[:5])}
        return {"state": "missing",
                "evidence": f"{len(rows)} host(s); a second one would make this a network",
                "detail": ""}
    if rule["id"] == "hunt":
        # the hunt panel is the `hunt` area's own list; it is not in the
        # twenty, so it is honestly unchecked unless the caller passed it
        if rows:
            return {"state": "done", "evidence": f"{len(rows)} indicator(s) being hunted",
                    "detail": ""}
        return {"state": "missing", "evidence": "nothing is being hunted", "detail": ""}
    # every other rule is "is there anything here at all", which is the same
    # question for a vault, a tunnel, a tripwire, a baseline and a case file
    if rows:
        return {"state": "done", "evidence": f"{len(rows)} entr(y/ies)",
                "detail": ", ".join(str(r.get("id") or r.get("name") or "") for r in rows[:3])}
    return {"state": "missing", "evidence": "the list is empty", "detail": ""}


def plan(panels: Dict[str, Any], limit: int = 8) -> Dict[str, Any]:
    """Every rule, and the ones worth doing now, worst-first.

    `gaps` is what the page leads with: the rules whose panel loaded and whose
    answer is "missing".  `unchecked` is kept apart and shown, because a plan
    that silently dropped the rules it could not evaluate would look like a
    plan with nothing wrong with it.
    """
    rows = []
    for rule in RULES:
        verdict = _verdict(rule, panels)
        rows.append({
            "id": rule["id"],
            "question": rule["question"],
            "call": rule["call"],
            "rpc": rule["rpc"],
            "why": rule["why"],
            "reads": rule["reads"],
            **verdict,
        })
    gaps = [r for r in rows if r["state"] == "missing"]
    done = [r for r in rows if r["state"] == "done"]
    unchecked = [r for r in rows if r["state"] == "unchecked"]
    return {
        "rows": rows,
        "gaps": gaps[:limit],
        "done": done,
        "unchecked": unchecked,
        "counts": {"gaps": len(gaps), "done": len(done), "unchecked": len(unchecked),
                   "total": len(rows)},
        "sentence": _sentence(len(gaps), len(done), len(unchecked)),
    }


def _sentence(gaps: int, done: int, unchecked: int) -> str:
    if gaps == 0 and unchecked == 0:
        return "nothing is missing: every check the console knows about came back satisfied"
    if gaps == 0:
        return (f"nothing the console could check is missing, and {unchecked} check(s) "
                f"could not be evaluated -- those are not the same as satisfied")
    head = (f"{gaps} thing(s) missing from the engagement, and {done} already done. "
            f"The list is about gaps, not order: an engagement that goes sideways "
            f"leaves this true whenever it is read.")
    if unchecked:
        head += f" {unchecked} check(s) could not be evaluated."
    return head
