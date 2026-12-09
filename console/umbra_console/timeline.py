"""The engagement as a sequence: what happened, in what order, to which host.

The console keeps three histories and none of them is a story:

  * `GET /api/history` -- what this console sent, with answers, in order;
  * the server's audit ledger -- every write, authoritative, per operator;
  * the panels -- the *current* state, which is what a page shows and what a
    person actually reads.

The question an operator asks at the end of a session, and the one that is
hardest to answer from current state, is "how did we get here": this host was
quiet for an hour and then three tasks ran, that credential arrived before the
lateral movement or after it, the persistence went in before the wipe.  Current
state cannot say; a list of calls can, if it is assembled rather than dumped.

This module assembles it.  Rows from several sources are normalised to one
shape -- time, host, act, outcome -- and then *segmented*: a gap longer than
`QUIET` splits the engagement into episodes, because a list of forty calls at
5-second intervals and a list of four calls spread over two days are different
stories and should not look the same.

It does not invent events.  A source that did not answer contributes nothing
and says so; a row with no time is placed last rather than at the epoch, and
counted as untimed.  A timeline that quietly put an undated row at 1970 would
be a timeline that lies about the one thing it exists to show.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

# A gap this long between two acts is a new episode rather than a pause in the
# same one.  Ten minutes is a guess, and it is written here so it can be
# argued with: a sweep produces gaps of seconds, an engagement produces gaps of
# hours, and the interesting boundary is somewhere between.
QUIET = 600


def _num(value: Any) -> Optional[float]:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return None
    return out if out > 0 else None


def from_history(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The console's own calls, as events.

    The history row already carries everything a timeline needs: when, which
    call, which host, and whether it worked.  The host is read from the wire
    the row kept, because that is the field the call actually carried.
    """
    out: List[Dict[str, Any]] = []
    for row in rows:
        wire = row.get("wire") or {}
        args = row.get("args") or {}
        host = wire.get("id") or wire.get("agent") or args.get("agent") or args.get("id") or ""
        out.append({
            "at": _num(row.get("at")),
            "source": "console",
            "host": str(host),
            "act": str(row.get("command") or ""),
            "rpc": str(row.get("rpc") or ""),
            "ok": bool(row.get("ok")),
            "detail": str(row.get("error") or "")[:160],
        })
    return out


def from_ledger(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The server's audit lines, if the caller has them.

    The ledger is the authoritative record and its shape is the server's, not
    this console's: `at` may be a seconds float or an RFC 3339 string, and the
    act may be under `cmd`, `rpc` or `action`.  The mapping is written out
    rather than guessed, and a line that names no time is kept with `at: None`.
    """
    out: List[Dict[str, Any]] = []
    for entry in entries:
        when = entry.get("at") or entry.get("time") or entry.get("ts")
        if isinstance(when, str):
            # RFC 3339 is the server's format; `fromisoformat` handles the
            # common case and a trailing Z, which older Pythons do not
            try:
                import datetime
                when = datetime.datetime.fromisoformat(
                    when.replace("Z", "+00:00")).timestamp()
            except ValueError:
                when = None
        out.append({
            "at": _num(when),
            "source": "ledger",
            # the ledger's own field names, which are not the console's: the
            # host is `agent_id` and the error is `err`.  Reading `agent` and
            # `error` left every ledger row hostless and silent about failures
            # -- a sequence with half its events unattached, which looked like
            # an engagement that touched nothing.
            "host": str(entry.get("agent_id") or entry.get("agent")
                        or entry.get("target") or ""),
            "act": str(entry.get("cmd") or entry.get("rpc") or entry.get("action") or ""),
            "rpc": str(entry.get("rpc") or ""),
            "ok": entry.get("ok") is not False,
            "detail": str(entry.get("err") or entry.get("error")
                           or entry.get("detail") or "")[:160],
        })
    return out


def build(events: List[Dict[str, Any]], quiet: int = QUIET) -> Dict[str, Any]:
    """One sequence: sorted, segmented, counted, with the hosts it touched.

    Sorting puts timed events in order and untimed ones last -- not first,
    which is what a `None` in a numeric sort would do if it were coerced to
    zero.  `untimed` is reported so the page can say how many it could not
    place rather than drawing them at the epoch.
    """
    timed = [e for e in events if e.get("at") is not None]
    untimed = [e for e in events if e.get("at") is None]
    timed.sort(key=lambda e: e["at"])
    ordered = timed + untimed

    episodes: List[Dict[str, Any]] = []
    for event in timed:
        if not episodes or event["at"] - episodes[-1]["until"] > quiet:
            episodes.append({"from": event["at"], "until": event["at"], "events": []})
        last = episodes[-1]
        last["events"].append(event)
        last["until"] = max(last["until"], event["at"])
    for index, episode in enumerate(episodes, 1):
        episode["n"] = index
        episode["ms"] = int((episode["until"] - episode["from"]) * 1000)
        episode["hosts"] = sorted({e["host"] for e in episode["events"] if e["host"]})
        episode["failed"] = sum(1 for e in episode["events"] if not e["ok"])

    hosts: Dict[str, Dict[str, Any]] = {}
    for event in ordered:
        key = event["host"] or "(no host)"
        entry = hosts.setdefault(key, {"host": key, "events": 0, "failed": 0,
                                       "first": None, "last": None, "acts": {}})
        entry["events"] += 1
        if not event["ok"]:
            entry["failed"] += 1
        if event["act"]:
            entry["acts"][event["act"]] = entry["acts"].get(event["act"], 0) + 1
        if event.get("at") is not None:
            entry["first"] = event["at"] if entry["first"] is None else min(entry["first"], event["at"])
            entry["last"] = event["at"] if entry["last"] is None else max(entry["last"], event["at"])

    failed = sum(1 for e in ordered if not e["ok"])
    return {
        "events": ordered,
        "episodes": episodes,
        "hosts": sorted(hosts.values(), key=lambda h: -h["events"]),
        "counts": {
            "events": len(ordered),
            "timed": len(timed),
            "untimed": len(untimed),
            "episodes": len(episodes),
            "failed": failed,
            "hosts": len(hosts),
        },
        "sentence": _sentence(len(ordered), len(episodes), len(hosts), failed, len(untimed)),
    }


def _sentence(events: int, episodes: int, hosts: int, failed: int, untimed: int) -> str:
    if not events:
        return "nothing has been sent yet, so there is no sequence to show"
    head = (f"{events} act(s) across {hosts} host(s), in {episodes} episode(s) -- "
            f"a gap of more than ten minutes starts a new one.")
    if failed:
        head += f" {failed} of them were refused."
    if untimed:
        head += (f" {untimed} carried no time and are shown last rather than placed "
                 f"at an hour they did not happen in.")
    return head


def from_panels(panels: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Current state as events, for the parts that carry their own time.

    The tasks panel is the one that does: a task has `created` and `finished`,
    and those two are the closest thing the server keeps to a sequence for work
    the console did not send (another operator's sweep, a scheduled task).  A
    panel that did not load contributes nothing -- the caller can see it failed.
    """
    out: List[Dict[str, Any]] = []
    tasks = panels.get("tasks") if isinstance(panels, dict) else None
    if not isinstance(tasks, dict) or not tasks.get("ok", True):
        return out
    for task in tasks.get("rows") or []:
        when = _num(task.get("created") or task.get("submitted"))
        if when is None:
            continue
        out.append({
            "at": when,
            "source": "task",
            "host": str(task.get("agent") or task.get("id") or ""),
            "act": str(task.get("kind") or task.get("cmd") or "task"),
            "rpc": "task.submit",
            "ok": str(task.get("state") or "").lower() not in ("failed", "error", "refused"),
            "detail": str(task.get("error") or "")[:160],
        })
    return out
