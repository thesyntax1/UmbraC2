"""The console's HTTP layer: one file, no framework, no build step.

Why not FastAPI/React: this repository has no JavaScript dependency and its
CI installs a hashed lock file; adding a Node toolchain to serve a page that
shows tables would be a new supply chain to defend, for tables.  The page is
one HTML file with one script, and the server is `http.server`.  What that
costs is written below where it bites.

The server is two things in one process:

  * the static page, from `static/`;
  * a JSON API that either reads the repository (the defence pack) or talks
    to a team server through the real operator client (`umbra_cli`).

It binds to 127.0.0.1 by default.  A console that can kill a beacon and
wipe an engagement must not appear on an interface because a flag defaulted
to something convenient.

Authentication is a random token that is generated at start-up, written to
a file only the operator can read, and required on every API call.  The page
reads it from the URL fragment, which browsers do not send to the server, so
it is not in the access log.

Everything that changes something is one endpoint, `POST /api/command`, and
what it can do is bounded by the catalogue: the command must exist, it must
be marked runnable, and its arguments are converted from strings using the
CLI's own declarations.  There is no path from the browser to arbitrary
Python.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
STATIC = os.path.join(os.path.dirname(HERE), "static")

sys.path.insert(0, os.path.join(ROOT, "operator"))

from umbra_console import catalog as catalog_mod          # noqa: E402
from umbra_console import pack as pack_mod               # noqa: E402
from umbra_console import panels as panels_mod           # noqa: E402
from umbra_console.history import HISTORY                # noqa: E402
from umbra_console import exposure as exposure_mod       # noqa: E402
from umbra_console import stagerplan as stagerplan_mod    # noqa: E402
from umbra_console import capabilities as caps_mod        # noqa: E402
from umbra_console import packdrift as packdrift_mod      # noqa: E402
from umbra_console import blindspot as blindspot_mod      # noqa: E402
from umbra_console import playbook as playbook_mod        # noqa: E402
from umbra_console import deployment as deployment_mod    # noqa: E402
from umbra_console import timeline as timeline_mod        # noqa: E402
from umbra_console import matrix as matrix_mod            # noqa: E402
from umbra_console import targeting as targeting_mod      # noqa: E402
from umbra_console import claims as claims_mod            # noqa: E402
from umbra_console import noise as noise_mod              # noqa: E402
from umbra_console import reach as reach_mod              # noqa: E402
from umbra_console import evidence as evidence_mod        # noqa: E402
from umbra_console import willitfire as willitfire_mod    # noqa: E402


# ---------------------------------------------------------------------------
# The team server: one client, reconnected when it drops
# ---------------------------------------------------------------------------

class Team:
    """The operator client, with the connection handled in one place.

    A browser tab is not a console: it disappears, and it comes back.  The
    client is kept and reconnected rather than rebuilt, because a rebuild
    costs a handshake per click, and the handshake is the expensive part.
    """

    def __init__(self) -> None:
        self.address = ""
        self.token = ""
        self.operator = ""
        self.role = ""
        self.client = None
        self.error = ""
        self.dropped = False
        self.lock = threading.Lock()
        self.connected_at = 0.0
        self.session_ids = {}   # task_id -> session id, as events announce them

    def configure(self, address: str, token: str, operator: str) -> dict:
        with self.lock:
            self.close()
            self.session_ids = {}
            self.address, self.token, self.operator = address, token, operator
            try:
                from umbra_cli.client import OperatorClient
                self.client = OperatorClient(address, token, operator, timeout=20)
                self.client.connect()
                who = self.client.rpc("whoami", {})
                self.role = (who.data or {}).get("role", "")
                self.connected_at = time.time()
                self.error = ""
                return {"connected": True, "address": address,
                        "operator": operator, "role": self.role,
                        "session": self.client.session_id.hex()}
            except Exception as exc:                      # noqa: BLE001 - reported, not raised
                self.client = None
                self.error = f"{type(exc).__name__}: {exc}"
                return {"connected": False, "error": self.error}

    def close(self) -> None:
        if self.client is not None:
            try:
                self.client.close()
            except Exception:                             # noqa: BLE001
                pass
        self.client = None

    def wait_session(self, task_id: str, timeout: float = 10.0) -> str:
        """The id of the session a task opened, once its first chunk lands.

        The beacon announces the id in the `meta` of the first streamed
        chunk -- an event, not a task field -- so this waits on the
        client's event queue the way the CLI's wait_for_session_id does,
        and remembers the answer per task: a poll that arrives after the
        chunk names the session at once.  Events for other tasks are
        passed over (and consumed: while a pane waits, this queue has
        exactly one reader, and nothing else in the console reads it).
        """
        deadline = time.time() + timeout
        with self.lock:
            known = self.session_ids.get(task_id, "")
            client = self.client
        if known:
            return known
        if client is None or not task_id:
            return ""
        while time.time() < deadline:
            event = client.next_event(timeout=0.5)
            if not event or event.get("kind") != "task.output":
                continue
            if event.get("task_id") != task_id:
                continue
            session = ((event.get("data") or {}).get("meta") or {}).get("session")
            if session:
                with self.lock:
                    self.session_ids[task_id] = str(session)
                return str(session)
        return ""

    def state(self) -> dict:
        if self.client is None:
            return {"connected": False, "address": self.address,
                    "operator": self.operator, "error": self.error,
                    "role": "", "session": "", "dropped": self.dropped}
        return {"connected": True, "address": self.address,
                "operator": self.operator, "role": self.role,
                "session": self.client.session_id.hex(),
                "since": self.connected_at, "error": "", "dropped": False}

    def rpc(self, cmd: str, args: dict) -> dict:
        if self.client is None:
            raise RuntimeError("no team server is connected; open the connection panel")
        started = time.time()
        try:
            result = self.client.rpc(cmd, _from_jsonable(args or {}))
        except Exception as exc:                      # noqa: BLE001 - the socket, mostly
            # A console whose server went away has to say so.  The first
            # version reported `connected` from the last successful call and
            # every panel then showed a broken pipe under a green dot, which
            # is worse than an error: it looks like the server is answering.
            self.error = f"{type(exc).__name__}: {exc}"
            self.dropped = True
            self.close()
            return {"ok": False, "data": {}, "error": self.error,
                    "ms": int((time.time() - started) * 1000), "rpc": cmd,
                    "disconnected": True}
        self.error = ""
        self.dropped = False
        return {"ok": result.ok, "data": _jsonable(result.data),
                "error": result.error or "",
                "ms": int((time.time() - started) * 1000), "rpc": cmd}


def _jsonable(value):
    """Bytes are base64 in JSON, and a set is a list; everything else is not."""
    import base64
    import datetime
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return {"base64": base64.b64encode(bytes(value)).decode(), "bytes": len(value)}
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)

def _from_jsonable(value):
    """The way back: a {'base64', 'bytes'} object in a request is bytes.

    `_jsonable` writes every bytes value that way, because JSON has no
    bytes.  A form that means to send bytes -- pushing a file to a host
    is the one that matters -- writes the same shape, and the client
    encodes it as the binary value it is, which is the only thing the
    agent's byte fields read.  Only the exact two-key shape converts;
    an ordinary map that carries those keys plus anything else is left
    alone, and so is text that is not really base64.
    """
    import base64
    if isinstance(value, dict):
        if set(value) == {"base64", "bytes"} and isinstance(value.get("base64"), str):
            try:
                return base64.b64decode(value["base64"])
            except Exception:            # noqa: BLE001 -- not actually bytes
                return value
        return {k: _from_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_from_jsonable(v) for v in value]
    return value



TEAM = Team()


# ---------------------------------------------------------------------------
# The catalogue: built once, from the CLI
# ---------------------------------------------------------------------------

_LOCK = threading.Lock()
_CATALOG: list = []
_STARTED_AT = time.time()


def commands() -> list:
    global _CATALOG
    with _LOCK:
        if not _CATALOG:
            from umbra_cli.cli import build_parser
            _CATALOG = catalog_mod.build(build_parser())
        return _CATALOG


def _agents() -> list:
    """The connected agent rows, or [] when nothing is connected.

    `agents.list` is the one call three routes make, and a refusal here means
    "no fleet", not "an error page": the capability pages draw an empty fleet
    and say so, which is what an operator with an unconnected console needs to
    read.
    """
    if TEAM.client is None:
        return []
    try:
        answer = TEAM.rpc("agents.list", {}) or {}
    except Exception:
        return []
    # `TEAM.rpc` returns the client's envelope (`{ok, data, error}`), and the
    # agent rows live under `data.agents`.  Reading the envelope itself made
    # every capability page report "no hosts are connected" on a console with
    # two live agents -- a wrong answer that looked exactly like a right one.
    payload = answer.get("data") if isinstance(answer.get("data"), dict) else answer
    if not payload.get("ok", True) and not payload.get("agents"):
        return []
    return payload.get("agents") or payload.get("rows") or []


def _command(path: str):
    for command in commands():
        if command.path == path:
            return command
    return None


# ---------------------------------------------------------------------------
# One host, in full
# ---------------------------------------------------------------------------

def _agent_detail(agent_id: str) -> dict:
    """Everything the server will say about one host, in one round trip.

    The page used to draw a table of agents and nothing about any one of them;
    "what is this host running" was six separate calls in the CLI.  One call
    per panel, and a panel that fails says so without taking the others down.
    """
    # The RPCs and their field names, read off the client rather than guessed:
    # `health` is a fleet call with no per-host form, persistence is a *task*
    # the beacon answers, and `transport.get` reads `agent`, not `target`.
    panels = {
        "agent": ("agents.info", {"id": agent_id}),
        "tasks": ("task.list", {"id": agent_id, "limit": 25}),
        "sessions": ("sessions.list", {"agent": agent_id}),
        "pivots": ("pivot.list", {"agent": agent_id}),
        "credentials": ("creds.list", {"agent": agent_id, "limit": 20}),
        "transports": ("transport.get", {"agent": agent_id}),
        "alerts": ("alerts.list", {"agent": agent_id}),
        "events": ("events.list", {"kind": "task", "limit": 20}),
    }
    out: dict = {"id": agent_id, "panels": {}}
    for name, (rpc, args) in panels.items():
        try:
            result = TEAM.rpc(rpc, args)
        except Exception as exc:                          # noqa: BLE001
            out["panels"][name] = {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                                   "rows": [], "data": {}}
            continue
        payload = result.get("data") if isinstance(result, dict) else None
        if not isinstance(payload, dict):
            payload = {}
        rows = payload.get("agents") or payload.get("tasks") or \
            payload.get("sessions") or payload.get("tunnels") or \
            payload.get("credentials") or payload.get("records") or \
            payload.get("alerts") or payload.get("events") or []
        if isinstance(rows, dict):
            rows = [rows]
        out["panels"][name] = {
            "ok": bool(result.get("ok")),
            "error": str(result.get("error") or ""),
            "data": payload,
            "rows": rows if isinstance(rows, list) else [],
        }
    return out


def _fanout(body: dict) -> dict:
    """One command, many hosts, one report.

    A sweep is the operator's most common write and the one a browser is
    worst at: twenty tabs, or twenty clicks that each block.  The work is
    done here, in threads, and the answer says per host what happened --
    including the hosts that refused, which is the part a fan-out must never
    hide behind a single "ok".

    The bound is real.  A hundred hosts at once is a hundred sockets to the
    team server and a console that stops answering while it waits; eight at
    a time is a sweep that finishes and stays usable.
    """
    name = str(body.get("command", "")).strip()
    command = _command(name)
    if command is None:
        return 404, {"error": f"no such command: {name}"}
    if not command.runnable:
        return 403, {"error": f"{name} is not runnable from the browser: {command.reason}"}
    agents = body.get("agents") or []
    if isinstance(agents, str):
        agents = [a.strip() for a in agents.split(",") if a.strip()]
    if not agents:
        return 400, {"error": "at least one agent is required"}
    # The host is the one field the fan-out supplies, so the coercion runs
    # with a placeholder in it: `_coerce` refuses a required positional, and
    # refusing the call before it was aimed anywhere would be the wrong error.
    raw = dict(body.get("args") or {})
    host_field = next((a.dest for a in command.args if a.dest == "agent"), None) or \
        next((o.dest for o in command.options
              if o.dest in ("agent", "filter")), None)
    if host_field:
        raw.setdefault(host_field, "__host__")
    try:
        args = _coerce(command, raw)
    except ValueError as exc:
        return 400, {"error": str(exc)}
    if host_field:
        for key in ("agent", "filter"):
            args.pop(key, None)
    rpc = str(body.get("rpc", "")).strip() or (command.rpc[0] if command.rpc else "")
    if rpc not in command.rpc:
        return 400, {"error": f"{rpc or '(none)'} is not one of {name}'s calls: "
                              f"{', '.join(command.rpc) or '(none)'}"}
    dry_run = bool(body.get("dry_run"))
    results = []
    lock = threading.Lock()
    queue = list(agents)
    started = time.time()

    def worker() -> None:
        while True:
            with lock:
                if not queue:
                    return
                agent_id = queue.pop(0)
            # The host is what the fan-out varies; everything else in the form
            # is the same call, which is the point.
            payload = dict(args)
            for key in ("agent", "filter"):
                if key in payload or key == "agent":
                    payload[key] = agent_id
            try:
                wire = catalog_mod.to_wire(command, payload)
            except ValueError as exc:
                with lock:
                    results.append({"agent": agent_id, "ok": False,
                                    "error": str(exc), "ms": 0})
                continue
            if dry_run:
                with lock:
                    results.append({"agent": agent_id, "ok": True, "dry_run": True,
                                    "wire": wire, "ms": 0})
                continue
            at = time.time()
            try:
                answer = TEAM.rpc(rpc, wire)
                ok = bool(answer.get("ok"))
                error = str(answer.get("error") or "")
                data = answer.get("data") or {}
            except Exception as exc:                      # noqa: BLE001
                ok, error, data = False, f"{type(exc).__name__}: {exc}", {}
            elapsed = int((time.time() - at) * 1000)
            with lock:
                results.append({"agent": agent_id, "ok": ok, "error": error,
                                "data": data, "wire": wire, "ms": elapsed})
            if not dry_run:
                HISTORY.add({"command": f"{name} (fan-out)", "rpc": rpc,
                             "args": payload, "wire": wire, "ok": ok,
                             "ms": elapsed, "error": error[:300],
                             "danger": command.danger, "operator": TEAM.operator})

    workers = [threading.Thread(target=worker, daemon=True)
               for _ in range(min(8, len(agents)))]
    for thread in workers:
        thread.start()
    for thread in workers:
        thread.join(timeout=90)
    results.sort(key=lambda r: str(r.get("agent")))
    answered = [r for r in results if r["ok"]]
    return 200, {
        "command": name, "rpc": rpc, "dry_run": dry_run,
        "agents": len(agents), "ok": len(answered),
        "failed": len(results) - len(answered),
        "partial": 0 < len(answered) < len(results),
        "ms": int((time.time() - started) * 1000),
        "results": results,
    }


def _coerce(command, payload: dict) -> dict:
    """Browser strings into the types the CLI declares, and nothing else.

    A form sends text.  The CLI declares a flag as a boolean or a value and a
    positional as required or not, and this is the only conversion performed:
    no `eval`, no `**kwargs`, no path from the page to a name that was not in
    the catalogue when the process started.
    """
    args: dict = {}
    for option in command.options:
        name = option.dest
        if name not in payload:
            continue
        value = payload[name]
        if option.kind == "flag":
            args[name] = bool(value) and str(value).lower() not in ("false", "0", "")
        else:
            if value in (None, ""):
                continue
            args[name] = value
    for arg in command.args:
        name = arg.dest
        value = payload.get(name)
        if value in (None, ""):
            if arg.required:
                raise ValueError(f"{name} is required")
            continue
        if arg.choices and str(value) not in arg.choices:
            raise ValueError(f"{name} must be one of: {', '.join(arg.choices)}")
        if arg.nargs in ("+", "*") and isinstance(value, str):
            value = [part for part in value.split(",") if part.strip()]
        args[name] = value
    return args


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

def _health() -> dict:
    """What the shell needs before it draws anything: is the local console
    process alive, how long has it been up, what can it offer, and is a team
    server attached?  The team server is separate on purpose -- a browser can
    be talking to a healthy Python console that has no Go server behind it,
    and the header should be able to say which of the two is missing."""
    catalog = commands()
    team = TEAM.state()
    return {
        "ok": True,
        "service": "umbra-console",
        "version": VERSION,
        "commands": len(catalog),
        "runnable": sum(1 for command in catalog if command.runnable),
        "started_at": _STARTED_AT,
        "uptime_s": round(max(0.0, time.time() - _STARTED_AT), 3),
        "team": {
            "connected": bool(team.get("connected")),
            "address": team.get("address", ""),
            "operator": team.get("operator", ""),
            "role": team.get("role", ""),
            "since": team.get("since", 0),
            "dropped": bool(team.get("dropped")),
            "error": team.get("error", ""),
        },
        "history": HISTORY.summary(),
    }


def api_get(path: str, query: dict) -> tuple:
    if path == "/api/health":
        return 200, _health()
    if path == "/api/team":
        return 200, TEAM.state()
    if path == "/api/catalog":
        groups: dict = {}
        for command in commands():
            groups.setdefault(command.group, []).append(command.to_json())
        return 200, {"groups": groups, "total": len(commands()),
                     "runnable": sum(1 for c in commands() if c.runnable)}
    if path == "/api/pack":
        return 200, pack_mod.rules()
    if path == "/api/pack/iocs":
        return 200, pack_mod.iocs()
    if path == "/api/pack/coverage":
        return 200, pack_mod.coverage()
    if path == "/api/pack/telemetry":
        return 200, pack_mod.telemetry()
    if path == "/api/pack/mapping":
        return 200, pack_mod.mapping()
    if path == "/api/pack/rendered":
        return 200, pack_mod.rendering()
    if path == "/api/pack/gates":
        return 200, pack_mod.gates()
    if path == "/api/agents":
        return 200, TEAM.rpc("agents.list", {})
    if path == "/api/session-id":
        # The id of an open session travels only in task.output events
        # (meta.session); task.get never carries it, so the browser
        # cannot ask for it after the fact.  Wait on the event stream
        # server-side, briefly, the way the CLI waits for it.
        task_id = str((query.get("task") or [""])[0])
        try:
            wait = float((query.get("wait") or ["6"])[0])
        except ValueError:
            wait = 6.0
        wait = max(0.0, min(wait, 30.0))
        return 200, {"session": TEAM.wait_session(task_id, wait) if task_id else ""}
    if path == "/api/panels":
        if TEAM.client is None:
            return 200, {"connected": False, "panels": {}}
        return 200, {"connected": True, "panels": panels_mod.collect(TEAM.rpc)}
    if path == "/api/history":
        try:
            limit = int((query.get("limit", ["100"])[0] or "100"))
        except ValueError:
            limit = 100
        only = (query.get("command", [""])[0] or "").strip()
        state = (query.get("ok", [""])[0] or "").strip().lower()
        ok = True if state == "true" else False if state == "false" else None
        return 200, HISTORY.rows(limit=min(max(limit, 1), 500), command=only, ok=ok)
    if path == "/api/history/summary":
        return 200, HISTORY.summary()
    if path == "/api/agent":
        agent_id = (query.get("id", [""])[0] or "").strip()
        if not agent_id:
            return 400, {"error": "id is required"}
        return 200, _agent_detail(agent_id)
    if path == "/api/stager/contract":
        # The server's own stager rules, read from `stager.go`: what it accepts
        # and which UMBRA_* variable each transport contributes.  The page
        # draws this next to the form so the seventeen fields are not a quiz.
        return 200, stagerplan_mod.contract()

    if path == "/api/playbook":
        # What the engagement is missing, read off the same panels the pages
        # read.  A rule whose panel was refused is `unchecked`, never
        # satisfied: a plan built on a panel that never loaded is a plan that
        # says "you have credentials" about a vault nobody could open.
        if TEAM.client is None:
            return 200, playbook_mod.plan({})
        panels = panels_mod.collect(TEAM.rpc)
        # the hunt list is not one of the twenty panels, and the rule that reads
        # it is the one that would otherwise say "nothing is being hunted"
        # without having looked
        panels["hunt"] = panels_mod._one(TEAM.rpc, "hunt.list")
        return 200, playbook_mod.plan(panels)

    if path == "/api/targeting":
        # Which host should take this call, and why in one sentence.  Every host
        # starts even, every reason is named with its weight, and a tie is
        # reported as a tie -- inventing a tiebreak would hide the fact that the
        # console has no reason to prefer one.
        agents = _agents()
        kinds = [r["kind"] for r in exposure_mod.kinds()]
        wanted = (query.get("kind") or [""])[0].strip()
        if wanted:
            if exposure_mod.for_kind(wanted) is None:
                return 404, {"error": f"the protocol names no kind {wanted!r}"}
            return 200, targeting_mod.rank(agents, wanted)
        return 200, targeting_mod.kinds_for(agents, kinds)

    if path == "/api/matrix":
        # The ATT&CK wall with the pack's answer on each square: what this
        # engagement has actually run (the server's own report), and whether a
        # rule would see it (the kinds the technique covers, scored by the
        # coverage table).  One square, both halves of the product.
        usage = None
        if TEAM.client is not None:
            try:
                answer = TEAM.rpc("attack.coverage", {})
                if answer.get("ok"):
                    usage = answer.get("data") or {}
            except Exception:                       # noqa: BLE001 - one source
                usage = None
        return 200, matrix_mod.wall(usage)

    if path == "/api/claims":
        # What the rules claim against what the wall maps.  A Sigma rule's
        # `attack.t1055` tag and the wall's "T1055 is inject" are two separate
        # statements, and nothing had ever compared them: the page separates a
        # technique a rule names, a technique only the map knows (whose "seen"
        # is inherited from its kinds), and a technique only a rule knows.
        return 200, claims_mod.report()

    if path == "/api/noise":
        # What one call costs in noise: how many rules would fire, on sensors
        # this deployment actually has.  `?kind=` prices one kind, without it
        # the whole protocol.  A rule whose sensor is missing is counted apart
        # and named -- a call is never quiet because nothing could see it.
        deployment_report = deployment_mod.report()
        known = [r["rule"] for r in deployment_report["rows"]]
        kinds = [r["kind"] for r in exposure_mod.kinds()]
        wanted = (query.get("kind") or [""])[0].strip()
        if wanted:
            if exposure_mod.for_kind(wanted) is None:
                return 404, {"error": f"the protocol names no kind {wanted!r}"}
            rows = noise_mod.kind_prices([wanted], deployment_report, known)
            return 200, {"rows": rows, "total": 1, "available": True,
                         "kind": wanted,
                         "sentence": rows[0]["why"]}
        return 200, noise_mod.fleet(kinds, deployment_report, known)

    if path == "/api/reach":
        # Which rules can reach which hosts.  `Deployment fit` asks whether a
        # rule's sensor exists; this asks the question that comes first -- is
        # the rule even written for the platform this fleet runs.  A rule that
        # reaches no host is a rule for another engagement, and the page says
        # so instead of counting it as detection.
        return 200, reach_mod.report(_agents())

    if path == "/api/evidence":
        # What each rule hands the analyst: its `fields` against the column the
        # rule actually matches on and the column the telemetry map names.  A
        # field nobody can point at a source for may arrive empty in the alert.
        return 200, evidence_mod.report()

    if path == "/api/willitfire":
        # The three axes folded into one verdict.  `Deployment fit` asks about
        # the sensor, `The reach of a rule` about the platform, and `The claim
        # wall` about the technique; a rule fires here only when all of them
        # hold.  A rule that fails is a file that parses, renders, passes lint,
        # deploys and is silent forever -- and nothing anywhere reports an
        # error.
        return 200, willitfire_mod.report(_agents())

    if path == "/api/timeline":
        # The engagement as a sequence rather than a state.  Assembled from the
        # console's own history and, when the server will give them, the tasks
        # that carry their own time -- current state cannot say "how did we get
        # here", and a list of calls can if it is assembled rather than dumped.
        events = timeline_mod.from_history(HISTORY.rows(limit=400)["rows"])
        sources = {"console": True, "ledger": False, "tasks": False}
        if TEAM.client is not None:
            try:
                ledger = TEAM.rpc("audit.tail", {"limit": 200})
                if ledger.get("ok"):
                    data = ledger.get("data") or {}
                    entries = data.get("audit") or data.get("entries") or []
                    events += timeline_mod.from_ledger(entries)
                    sources["ledger"] = True
            except Exception:                       # noqa: BLE001 - one source
                pass
            try:
                tasks = panels_mod._one(TEAM.rpc, "task.list")
                if tasks.get("ok"):
                    events += timeline_mod.from_panels({"tasks": tasks})
                    sources["tasks"] = True
            except Exception:                       # noqa: BLE001 - one source
                pass
        report = timeline_mod.build(events)
        report["sources"] = sources
        return 200, report

    if path == "/api/deployment":
        # Will this rule fire *here*?  The logsource a rule declares against the
        # telemetry map's own "out of the box" column: a rule reading Sysmon 10
        # on a host with no Sysmon parses, renders, deploys and returns nothing
        # forever, with no error anywhere.
        state = (query.get("state") or [""])[0].strip()
        report = deployment_mod.report()
        if state:
            report["rows"] = [r for r in report["rows"] if r["state"] == state]
        return 200, report

    if path == "/api/blindspot":
        # What the fleet can do and nobody would see: the capability lists
        # intersected with the coverage table.  Silencing on *every* host that
        # has a kind is the strong form of the finding, because it cannot be
        # explained away by pointing at a machine that does record it.
        agents = _agents()
        kinds = [r["kind"] for r in exposure_mod.kinds()]
        report = blindspot_mod.fleet(agents, kinds)
        wanted = (query.get("agent") or [""])[0].strip()
        if wanted:
            report["hosts"] = [h for h in report["hosts"] if h["agent"] == wanted]
        return 200, report

    if path == "/api/packdrift":
        # Every indicator against the file it says it came from.  The pack's
        # provenance is a claim that decays as the implant is refactored, and
        # nothing checked it after the day it was written; this does.
        state = (query.get("state") or [""])[0].strip()
        report = packdrift_mod.report()
        if state:
            report["rows"] = [r for r in report["rows"] if r["state"] == state]
        return 200, report

    if path == "/api/capabilities":
        # What the fleet can actually run, from the `caps` every beacon
        # negotiated at hello.  A kind no host has is a build problem, not a
        # host problem, and the two are different answers to the same question.
        agents = _agents()
        kinds = [r["kind"] for r in exposure_mod.kinds()]
        report = caps_mod.fleet(agents, kinds)
        report["hosts"] = [caps_mod.host_report(a, kinds) for a in agents]
        return 200, report

    if path == "/api/capabilities/host":
        wanted = (query.get("id") or [""])[0].strip()
        if not wanted:
            return 400, {"error": "id is required"}
        agents = _agents()
        found = next((a for a in agents if str(a.get("id")) == wanted), None)
        if found is None:
            return 404, {"error": f"no connected host {wanted!r}"}
        kinds = [r["kind"] for r in exposure_mod.kinds()]
        report = caps_mod.host_report(found, kinds)
        report["reachable"] = caps_mod.reachable([found], kinds)["safe"]
        return 200, report

    if path == "/api/capabilities/kind":
        wanted = (query.get("kind") or [""])[0].strip()
        if not wanted:
            return 400, {"error": "kind is required"}
        agents = _agents()
        if exposure_mod.for_kind(wanted) is None:
            return 404, {"error": f"the protocol names no kind {wanted!r}"}
        return 200, caps_mod.explain(wanted, agents)

    if path == "/api/exposure":
        rows = exposure_mod.kinds()
        verdict = (query.get("verdict") or [""])[0].strip()
        if verdict:
            rows = [r for r in rows if r["verdict"] == verdict]
        return 200, {"rows": rows, "summary": exposure_mod.summary(exposure_mod.kinds())}

    if path == "/api/exposure/rule":
        wanted = (query.get("rule") or [""])[0].strip()
        if not wanted:
            return 400, {"error": "rule is required"}
        detail = exposure_mod.rule_detail(wanted)
        if not detail["found"]:
            return 404, {"error": f"the pack has no rule {wanted!r}"}
        return 200, detail

    if path == "/api/exposure/query":
        rule = (query.get("rule") or [""])[0].strip()
        target = (query.get("target") or ["eql"])[0].strip()
        if not rule:
            return 400, {"error": "rule is required"}
        text = exposure_mod.query_text(rule, target)
        if text is None:
            return 404, {"error": f"no rendered {target} query for {rule!r}; "
                                  f"targets are {', '.join(sorted(exposure_mod._coverage.TARGETS))}"}
        return 200, {"rule": rule, "target": target, "text": text}

    if path == "/api/exposure/session":
        # The session against the pack: what this console actually sent, scored
        # by the coverage table.  Reads the history it already keeps -- nothing
        # new is recorded for this, and nothing is sent to the team server.
        limit = int((query.get("limit") or ["500"])[0] or 500)
        return 200, exposure_mod.score_history(HISTORY.rows(limit=limit)["rows"])

    if path == "/api/exposure/summary":
        return 200, exposure_mod.summary(exposure_mod.kinds())

    if path == "/api/exposure/kind":
        wanted = (query.get("kind") or [""])[0].strip()
        if not wanted:
            return 400, {"error": "kind is required"}
        found = exposure_mod.for_kind(wanted)
        if found is None:
            return 404, {"error": f"the protocol names no kind {wanted!r}",
                         "kinds": len(exposure_mod.kinds())}
        return 200, found

    if path == "/api/search":
        needle = (query.get("q", [""])[0] or "").lower()
        if not needle:
            return 400, {"error": "q is required"}
        hits = []
        for command in commands():
            blob = " ".join([command.path, command.group, command.help,
                             " ".join(a.dest for a in command.args),
                             " ".join(o.name for o in command.options)]).lower()
            if needle in blob:
                hits.append(command.to_json())
        return 200, {"query": needle, "hits": hits}
    return 404, {"error": f"no such endpoint: {path}"}


def api_post(path: str, body: dict) -> tuple:
    if path == "/api/connect":
        address = str(body.get("address", "")).strip()
        token = str(body.get("token", "")).strip()
        operator = str(body.get("operator", "operator")).strip() or "operator"
        if not address or not token:
            return 400, {"error": "address and token are required"}
        return 200, TEAM.configure(address, token, operator)

    if path == "/api/history/clear":
        # the console's own working view only: the server's audit ledger is
        # written by the server and is not reachable from here
        return 200, {"cleared": HISTORY.clear()}

    if path == "/api/disconnect":
        TEAM.close()
        return 200, {"connected": False}

    if path == "/api/rpc":
        cmd = str(body.get("cmd", "")).strip()
        if not cmd:
            return 400, {"error": "cmd is required"}
        try:
            return 200, TEAM.rpc(cmd, body.get("args") or {})
        except Exception as exc:                          # noqa: BLE001
            return 200, {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                         "data": {}, "rpc": cmd, "ms": 0}

    if path == "/api/command":
        name = str(body.get("command", "")).strip()
        command = _command(name)
        if command is None:
            return 404, {"error": f"no such command: {name}"}
        if not command.runnable:
            return 403, {"error": f"{name} is not runnable from the browser: {command.reason}"}
        try:
            args = _coerce(command, body.get("args") or {})
        except ValueError as exc:
            return 400, {"error": str(exc)}
        # A command's declared RPCs are what the console will send; the
        # browser names one of those and nothing else.  A command with more
        # than one (a group like `armory`) is sent as its first declared RPC
        # unless the page names the one it means, which is what the form does.
        rpc = str(body.get("rpc", "")).strip() or (command.rpc[0] if command.rpc else "")
        if rpc not in command.rpc:
            return 400, {"error": f"{rpc or '(none)'} is not one of {name}'s calls: "
                                  f"{', '.join(command.rpc) or '(none)'}"}
        wire = catalog_mod.to_wire(command, args)
        if body.get("dry_run"):
            return 200, {"dry_run": True, "command": name, "rpc": rpc,
                         "args": args, "wire": wire}
        started = time.time()
        try:
            result = TEAM.rpc(rpc, wire)
        except Exception as exc:                          # noqa: BLE001
            result = {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                      "data": {}}
        elapsed = int((time.time() - started) * 1000)
        result["command"] = name
        result["args"] = args
        result["wire"] = wire
        result["total_ms"] = elapsed
        # The history is written here, after the answer, so the row says what
        # actually happened and not what was attempted.  A dry run is not
        # recorded: nothing was sent.
        entry = HISTORY.add({
            "command": name, "rpc": rpc, "args": args, "wire": wire,
            "ok": bool(result.get("ok")), "ms": elapsed,
            "error": str(result.get("error") or "")[:300],
            "danger": command.danger, "operator": TEAM.operator,
        })
        result["seq"] = entry["seq"]
        return 200, result

    if path == "/api/stager/plan":
        # Would this stager build, and what would it carry.  Sends nothing to
        # the team server: the checks are the ones in the server's source, and
        # they are cheaper to run here than to learn from a refusal.
        return 200, stagerplan_mod.plan(dict(body or {}))

    if path == "/api/rehearse":
        # What would see this call, on this host, before it is made.  It sends
        # nothing and touches no engagement state: the whole point is that an
        # operator can ask before committing, not after reading a markdown file.
        kind = str(body.get("kind", "")).strip()
        agent = str(body.get("agent", "")).strip()
        if not kind:
            return 400, {"error": "kind is required"}
        if not agent:
            return 400, {"error": "agent is required"}
        command = _command("task")
        report = exposure_mod.rehearse(kind, agent, command)
        if not report["ok"]:
            return 404, report
        return 200, report

    if path == "/api/fanout":
        code, report = _fanout(body)
        return code, report

    if path == "/api/scan":
        paths = body.get("paths") or []
        if isinstance(paths, str):
            paths = [p for p in paths.split(",") if p.strip()]
        if not paths:
            return 400, {"error": "at least one path is required"}
        # Only paths that exist are handed to the walker: a typo is a message,
        # not an empty result that looks like a clean host.
        missing = [p for p in paths if not os.path.exists(os.path.expanduser(p))]
        if missing:
            return 400, {"error": f"no such path: {', '.join(missing)}"}
        started = time.time()
        result = pack_mod.scan([os.path.expanduser(p) for p in paths],
                               follow=bool(body.get("follow")),
                               only=str(body.get("only") or ""))
        result["seconds"] = round(time.time() - started, 2)
        result["paths"] = paths
        return 200, result

    if path == "/api/gate":
        name = str(body.get("gate", "")).strip()
        try:
            return 200, pack_mod.gate(name)
        except KeyError:
            return 404, {"error": f"no such gate: {name}; try one of "
                                  f"{', '.join(pack_mod.GATES)}"}

    if path == "/api/ledger":
        target = str(body.get("path", "")).strip()
        if not target:
            return 400, {"error": "path is required"}
        if not os.path.isfile(os.path.expanduser(target)):
            return 400, {"error": f"not a file: {target}"}
        return 200, pack_mod.ledger(os.path.expanduser(target))

    return 404, {"error": f"no such endpoint: {path}"}


VERSION = "0.1.0"


# ---------------------------------------------------------------------------
# The page and its token
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "umbra-console/" + VERSION
    token = ""

    def log_message(self, fmt, *args):                    # noqa: A003 - the stdlib name
        # One line per request, and the token is never in it: it arrives in a
        # header, not in the query string.  The request id is the join key
        # between this line, the X-Request-Id response header, and the
        # request_id field on an error body.
        request_id = getattr(self, "_request_id_value", "-")
        sys.stderr.write("console %s %s\n" % (request_id, fmt % args))

    def _authorised(self) -> bool:
        header = self.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            header = header[7:]
        header = header or self.headers.get("X-Umbra-Token", "")
        return secrets.compare_digest(header, self.token)

    def _send(self, code: int, payload, kind: str = "application/json"):
        request_id = getattr(self, "_request_id_value", "") or secrets.token_hex(8)
        self._request_id_value = request_id
        if isinstance(payload, dict) and payload.get("error") and "request_id" not in payload:
            payload = {**payload, "request_id": request_id}
        if not isinstance(payload, (bytes, bytearray)):
            payload = json.dumps(payload, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Request-Id", request_id)
        self.send_header("Cache-Control", "no-store")
        # The page has one inline script and one inline style; naming them is
        # narrower than 'unsafe-inline' and it is what the server's own
        # dashboard does, for the same reason.
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):                                     # noqa: N802 - stdlib
        self._request_id_value = secrets.token_hex(8)
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/", "/index.html"):
            page = os.path.join(STATIC, "index.html")
            body = open(page, "rb").read()
            self._send(200, body, "text/html")
            return
        if path.startswith("/static/"):
            name = os.path.basename(path)
            target = os.path.join(STATIC, name)
            if not os.path.isfile(target):
                self._send(404, "not found", "text/plain")
                return
            self._send(200, open(target, "rb").read(), _kind(name))
            return
        if not path.startswith("/api/"):
            self._send(404, {"error": "not found"})
            return
        if not self._authorised():
            self._send(401, {"error": "the console token is required"})
            return
        try:
            code, payload = api_get(path, parse_qs(parsed.query))
        except Exception as exc:                          # noqa: BLE001
            code, payload = 500, {"error": f"{type(exc).__name__}: {exc}"}
        self._send(code, payload)

    def do_POST(self):                                    # noqa: N802 - stdlib
        self._request_id_value = secrets.token_hex(8)
        parsed = urlparse(self.path)
        if not self._authorised():
            self._send(401, {"error": "the console token is required"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except ValueError as exc:
            self._send(400, {"error": f"invalid JSON: {exc}"})
            return
        try:
            code, payload = api_post(parsed.path, body)
        except Exception as exc:                          # noqa: BLE001
            code, payload = 500, {"error": f"{type(exc).__name__}: {exc}"}
        self._send(code, payload)


def _kind(name: str) -> str:
    return {".html": "text/html", ".js": "text/javascript",
            ".css": "text/css", ".svg": "image/svg+xml",
            ".json": "application/json"}.get(os.path.splitext(name)[1], "text/plain")


def make_server(host: str, port: int, token: str) -> ThreadingHTTPServer:
    global _STARTED_AT
    _STARTED_AT = time.time()
    Handler.token = token
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    return httpd


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address (default 127.0.0.1; a console that can wipe an "
                         "engagement does not belong on a public interface by default)")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--token", default="",
                    help="the console token (default: generated once and written to "
                         "--token-file)")
    ap.add_argument("--token-file", default=os.path.expanduser("~/.umbra-console-token"))
    ap.add_argument("--print-url", action="store_true",
                    help="print the URL with the token in the fragment and exit")
    args = ap.parse_args()

    token = args.token
    if not token:
        if os.path.isfile(args.token_file):
            token = open(args.token_file, encoding="utf-8").read().strip()
        if not token:
            token = secrets.token_urlsafe(32)
            with open(args.token_file, "w", encoding="utf-8") as handle:
                handle.write(token + "\n")
            os.chmod(args.token_file, 0o600)
    url = f"http://{args.host}:{args.port}/#token={token}"
    if args.print_url:
        print(url)
        return 0

    httpd = make_server(args.host, args.port, token)
    print(f"UmbraC2 console: http://{args.host}:{httpd.server_address[1]}/")
    print(f"  {len(commands())} commands, "
          f"{sum(1 for c in commands() if c.runnable)} runnable from the browser")
    print(f"  token in {args.token_file} (0600); open the page, it asks for it once")
    print(f"  url: {url}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        httpd.server_close()
        TEAM.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
