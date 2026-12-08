"""The operational panels: the state of an engagement, in one answer.

The console's command catalogue can reach every operation, but a person who
opens a page wants to *see* the engagement before they reach for a button:
who is online, what is queued, what went wrong, what has been found.  That is
what the server's built-in Go dashboard (`server/internal/dash`) shows, and
it is what this module gives the console -- the same panels, read from the
same RPCs, over the same client.

Why one endpoint (`GET /api/panels`) and not fifteen: the page draws all of
them at once, and fifteen round trips on a tab switch is fifteen chances to
be half-drawn.  A panel that fails does not fail the request -- its error is
put in its own place, so one refused read does not blank the page.

Nothing here writes.  Every call is a read command; the writes are the
console's command forms, where the role check and the audit line already are.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Tuple

# panel name -> (rpc, args, the field the list lives in)
#
# `field` is what the page iterates.  It is declared rather than guessed
# because the server answers `{"count": 2, "agents": [...]}` for one panel and
# `{"alerts": [...]}` for another, and a page that guesses shows an empty
# table on the day a key is renamed.
PANELS: List[Tuple[str, str, str]] = [
    ("agents", "agents.list", "agents"),
    ("tasks", "task.list", "tasks"),
    ("events", "events.list", "events"),
    ("persistence", "agents.list", "agents"),        # the list carries the state
    ("credentials", "creds.list", "credentials"),
    ("trips", "canary.list", "canaries"),
    ("baseline", "baseline.list", "entries"),
    ("approvals", "approval.list", "requests"),
    ("silences", "silence.list", "watches"),
    ("onboard", "onboard.list", "playbooks"),
    ("workflows", "workflow.list", "workflows"),
    ("alerts", "alerts.list", "alerts"),
    ("cases", "case.list", "cases"),
    ("dossiers", "dossier.list", "dossiers"),
    ("notes", "note.list", "notes"),
    ("hooks", "hook.list", "hooks"),
    ("transports", "transport.list", "routes"),
    ("pivots", "pivot.list", "tunnels"),
    ("queue", "server.queue", ""),
    ("health", "health.fleet", "reports"),
]


def collect(rpc: Callable[[str, Dict[str, Any]], Dict[str, Any]]) -> Dict[str, Any]:
    """Every panel, read in parallel, with each one's failure kept to itself.

    The reads go out at the same time because the client is one connection
    and the server answers them in order: eight slow panels would otherwise
    be eight timeouts one after another.  The cap is deliberately low --
    this is a page render, not a scan, and the server has a per-operator
    rate limit for a reason.
    """
    panels: Dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {name: pool.submit(_one, rpc, command) for name, command, _f in PANELS}
        for name, command, field in PANELS:
            try:
                panels[name] = futures[name].result(timeout=25)
            except Exception as exc:              # noqa: BLE001 - one panel, not the page
                panels[name] = {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                                "rows": [], "data": {}}
            panels[name]["field"] = field

    # A connection that dropped half-way through is one fact, not twenty.
    # Saying "broken pipe" twenty times makes the page look broken; saying
    # it once, with the rest of the panels marked as unread, is the truth.
    dropped = [name for name, panel in panels.items()
               if not panel.get("ok") and ("Broken pipe" in str(panel.get("error", ""))
                                           or "not connected" in str(panel.get("error", ""))
                                           or "timeout" in str(panel.get("error", "")).lower())]
    if len(dropped) > 6:
        # Every panel, not only the ones that had succeeded: the twenty
        # copies of "broken pipe" are the thing this is replacing, so they go
        # too.
        for name, panel in panels.items():
            panel.update({"ok": False, "rows": [], "data": {},
                          "error": "the connection to the team server dropped"})
        panels["reach"] = {"ok": False, "inferred": False, "nodes": [], "edges": [],
                           "error": "the connection to the team server dropped"}
        return panels

    # The reach: the pivots between the agents, as a picture the page can draw
    # without knowing what a tunnel is.
    panels["reach"] = _reach(panels)
    return panels


def _one(rpc, command: str) -> Dict[str, Any]:
    try:
        result = rpc(command, {})
    except Exception as exc:                          # noqa: BLE001 - one read
        # The server's rpc() catches the socket errors; a reader handed in by
        # a test may not.  Both mean the same thing to a panel.
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                "rows": [], "data": {}, "rpc": command}
    if not result.get("ok"):
        return {"ok": False, "error": result.get("error", "the read was refused"),
                "rows": [], "data": {}, "rpc": command}
    data = result.get("data") or {}
    field = next((f for name, cmd, f in PANELS if cmd == command), "")
    rows = data.get(field) if field else None
    if rows is None and field:
        rows = data.get(field.rstrip("s")) if isinstance(data.get(field.rstrip("s")), list) else []
    return {"ok": True, "error": "", "data": data, "rpc": command,
            "rows": rows if isinstance(rows, list) else [],
            "count": data.get("count", len(rows) if isinstance(rows, list) else 0)}


def _reach(panels: Dict[str, Any]) -> Dict[str, Any]:
    """Nodes and edges for the reach panel.

    The topology is the server's answer when it has one; when it does not,
    the edges are inferred from the pivots' own records -- an agent that
    reaches through another names it.  A picture that is inferred says so.
    """
    pivots = panels.get("pivots", {})
    data = pivots.get("data") or {}
    topology = data.get("topology") if isinstance(data, dict) else None
    if isinstance(topology, dict) and (topology.get("nodes") or topology.get("edges")):
        return {"ok": True, "inferred": False, "nodes": topology.get("nodes", []),
                "edges": topology.get("edges", [])}
    agents = panels.get("agents", {}).get("rows") or []
    tunnels = data.get("tunnels") if isinstance(data, dict) else None
    edges = []
    for tunnel in tunnels or []:
        if not isinstance(tunnel, dict):
            continue
        edges.append({"from": tunnel.get("via") or tunnel.get("parent") or "",
                      "to": tunnel.get("agent") or tunnel.get("id") or "",
                      "kind": tunnel.get("kind") or "tunnel"})
    for agent in agents:
        parent = agent.get("via") if isinstance(agent, dict) else None
        if parent and agent.get("id"):
            edges.append({"from": parent, "to": agent["id"], "kind": "pivot"})
    nodes = [{"id": a.get("id"), "host": a.get("host"), "state": a.get("state")}
             for a in agents if isinstance(a, dict) and a.get("id")]
    return {"ok": True, "inferred": True, "nodes": nodes, "edges": edges}
