"""The catalogue: every command the console can run, generated from the CLI.

The console does not keep a list of commands.  A list would be wrong within a
week -- there are 130 top-level commands and 14 of them have their own
sub-commands -- and a hand-kept copy is exactly the kind of file that goes
stale quietly, which this repository treats as a bug.

So the catalogue is the console's own argparse tree, walked at start-up.  The
menu, the forms, the required arguments and the allowed values all come from
the same declaration the command line parses with: a flag that exists in
`umbra_cli.cli` exists in the browser, and a flag that is added there appears
in the browser without anybody editing a second file.

What this cannot invent is the mapping from a browser form to an RPC.  Some
commands are one RPC (`agents.kill`), some are a flow of several (`armory`,
`scan`), and some are local to the operator's machine (`clean`, `pin`,
`db`) and have no meaning for a server.  Those are declared in `SCHEMES`
below, and a command with no scheme is shown in the catalogue -- so the page
can tell an operator what the tool does -- but marked as not runnable from
here, with the reason.  The test suite fails when a command exists in the
CLI and has no entry in either place, so "not runnable" is always a decision
somebody wrote down and never a command that was forgotten.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# What the tree looks like
# ---------------------------------------------------------------------------

@dataclass
class Option:
    """One flag of one command, in the shape a form needs."""

    name: str                 # --json
    dest: str                 # json
    kind: str                 # "flag" | "value" | "choice"
    choices: List[str] = field(default_factory=list)
    default: Any = None
    metavar: str = ""
    help: str = ""
    required: bool = False

    def to_json(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "dest": self.dest,
            "kind": self.kind,
            "choices": self.choices,
            "default": self.default if isinstance(self.default, (str, int, float, bool)) or self.default is None else str(self.default),
            "metavar": self.metavar,
            "help": self.help,
            "required": self.required,
        }


@dataclass
class Arg:
    """One positional argument of one command."""

    dest: str
    nargs: Optional[str] = None
    choices: List[str] = field(default_factory=list)
    help: str = ""
    required: bool = True

    def to_json(self) -> Dict[str, Any]:
        return {
            "dest": self.dest,
            "nargs": self.nargs,
            "choices": self.choices,
            "help": self.help,
            "required": self.required,
        }


@dataclass
class Command:
    """One command, as the console sees it."""

    path: str                       # "armory" or "queue.hold"... actually "armory"
    group: str                      # the help text's section, when it has one
    help: str
    args: List[Arg]
    options: List[Option]
    subcommands: List[str]          # ["list", "install", ...] when it is a group
    runnable: bool
    reason: str                     # why not, when runnable is False
    rpc: List[str]                  # the RPCs this command may send
    danger: str                     # "", "write", "destructive"
    argmap: Dict[str, Any] = field(default_factory=dict)   # form field -> wire field
    required: List[str] = field(default_factory=list)      # fields the server insists on
    parent: str = ""                # "hunt" for "hunt.add"
    subcommand: str = ""            # "add" for "hunt.add"


    def to_json(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "group": self.group,
            "help": self.help,
            "args": [a.to_json() for a in self.args],
            "options": [o.to_json() for o in self.options],
            "subcommands": self.subcommands,
            "runnable": self.runnable,
            "reason": self.reason,
            "rpc": self.rpc,
            "danger": self.danger,
            "argmap": self.argmap,
            "fields": sent_fields(self),
            "parent": self.parent,
            "subcommand": self.subcommand,
            "required": self.required,
        }


# ---------------------------------------------------------------------------
# What each command sends
# ---------------------------------------------------------------------------
#
# `rpc` is every command name this CLI line may put on the wire.  It is not
# derived from the arguments because a flow chooses its RPC from a positional
# (`armory install` vs `armory list`), so the honest declaration is the set.
#
# `danger` is the console's own word, not the server's:
#   "write"       changes state that can be changed back
#   "destructive" cannot -- a wipe, a kill, a panic, a deletion
# The server still decides; the console asks before it sends these.

SCHEMES: Dict[str, Dict[str, Any]] = {
    "agents": {"rpc": ["agents.list"], "danger": ""},
    "whoami": {"rpc": ["whoami"], "danger": ""},
    "operators": {"rpc": ["operators.list"], "danger": ""},
    "chat": {"rpc": ["chat.send", "chat.history", "chat.operators"], "danger": "write"},
    "focus": {"rpc": ["operators.focus"], "danger": "write"},
    "claim": {"rpc": ["task.claim"], "danger": "write"},
    "assign": {"rpc": ["task.assign"], "danger": "write"},
    "inbox": {"rpc": ["task.list"], "danger": ""},
    "handover": {"rpc": ["team.handover"], "danger": "write"},
    "release": {"rpc": ["task.release", "queue.release"], "danger": "write"},
    "schedule": {"rpc": ["schedule.add", "schedule.list", "schedule.remove"],
                 "danger": "write"},
    "stats": {"rpc": ["server.stats"], "danger": ""},
    "quiet": {"rpc": ["server.quiet"], "danger": "write"},
    "queue": {"rpc": ["queue.hold", "queue.release", "queue.holds"], "danger": "write"},
    "hold": {"rpc": ["queue.hold"], "danger": "write"},
    "freeze": {"rpc": ["engagement.freeze"], "danger": "destructive"},
    "compare": {"rpc": ["fleet.compare"], "danger": ""},
    "keys": {"rpc": ["keys.rotate"], "danger": "write"},
    "rotate": {"rpc": ["tokens.rotate", "operator.otp.rotate"], "danger": "write"},
    "tokens": {"rpc": ["tokens.list", "tokens.rotate"], "danger": "write"},
    "priority": {"rpc": ["task.priority"], "danger": "write"},
    "audit": {"rpc": ["audit.tail", "audit.verify"], "danger": ""},
    "hunt": {"rpc": ["hunt.add", "hunt.list", "hunt.remove", "hunt.sweep"], "danger": "write"},
    "health": {"rpc": ["health.fleet"], "danger": ""},
    "case": {"rpc": ["case.create", "case.list", "case.get", "case.add", "case.close"], "danger": "write"},
    "approval": {"rpc": ["approval.request", "approval.list", "approval.get", "approval.approve"], "danger": "write"},
    "canary": {"rpc": ["canary.plant", "canary.list", "canary.get", "canary.check", "canary.remove"], "danger": "write"},
    "baseline": {"rpc": ["baseline.add", "baseline.list", "baseline.remove", "baseline.check"], "danger": "write"},
    "dossier": {"rpc": ["dossier.list"], "danger": ""},
    "note": {"rpc": ["note.add", "note.list", "note.show", "note.remove"], "danger": "write"},
    "hook": {"rpc": ["hook.add", "hook.list", "hook.remove", "hook.test"], "danger": "write"},
    "otp": {"rpc": ["operator.otp.status", "operator.otp.rotate", "operator.otp.remove"], "danger": "write"},
    "info": {"rpc": ["agents.info"], "danger": ""},
    "run": {"rpc": ["armory.run", "alias.run"], "danger": "write"},
    "rpc": {"rpc": [], "danger": "destructive",
            "reason": "the raw RPC escape hatch; the server checks the role either way, "
                      "but a form that can send anything is a form nobody can review"},
    "batch": {"rpc": ["task.bulk"], "danger": "write",
              "reason": "a batch is a plan file on the operator's own disk: the page can "
                        "send one task (the task page) but it cannot read a file it was "
                        "not given"},
    "workflow": {"rpc": ["workflow.list", "workflow.add", "workflow.remove", "workflow.run", "workflow.status"], "danger": "write"},
    "task": {"rpc": ["task.submit"], "danger": "write"},
    "download": {"rpc": ["artifact.get"], "danger": ""},
    "upload": {"rpc": ["artifact.put"], "danger": "write"},
    "tasks": {"rpc": ["task.list"], "danger": ""},
    "result": {"rpc": ["task.get"], "danger": ""},
    "cancel": {"rpc": ["task.cancel"], "danger": "destructive"},
    "retry": {"rpc": ["task.retry"], "danger": "write"},
    "tag-rule": {"rpc": ["tag.rule.add", "tag.rule.list", "tag.rule.remove"], "danger": "write"},
    "watch": {"rpc": ["events.list"], "danger": ""},
    "wipe": {"rpc": ["engagement.wipe", "forensics.wipe"], "danger": "destructive"},
    "survey": {"rpc": ["forensics.survey"], "danger": "write"},
    "forensics": {"rpc": ["forensics.survey", "forensics.verify", "forensics.report",
                          "forensics.timeline", "forensics.self", "forensics.decommission",
                          "forensics.deadman", "forensics.wipe"], "danger": "destructive"},
    "scrub": {"rpc": ["forensics.wipe"], "danger": "destructive"},
    "verify": {"rpc": ["artifact.verify", "forensics.verify"], "danger": ""},
    "journal": {"rpc": ["forensics.timeline"], "danger": "write"},
    "vanish": {"rpc": ["engagement.wipe"], "danger": "destructive"},
    "decommission": {"rpc": ["task.submit"], "danger": "destructive"},
    "clean": {"rpc": [], "danger": "write",
              "reason": "local hygiene of the operator's own machine: it runs without a server"},
    "deadman": {"rpc": ["forensics.deadman"], "danger": "write"},
    "cleanup": {"rpc": ["forensics.wipe", "task.submit"], "danger": "destructive"},
    "sessions": {"rpc": ["sessions.list"], "danger": ""},
    "events": {"rpc": ["events.list"], "danger": ""},
    "sleep": {"rpc": ["agents.sleep"], "danger": "write"},
    "kill": {"rpc": ["agents.kill"], "danger": "destructive"},
    "pivot": {"rpc": ["pivot.list", "pivot.open", "pivot.extend", "pivot.close",
                      "pivot.claim", "pivot.release", "pivot.map"], "danger": "write"},
    # `p2p` is a task, not an RPC: the agent runs the client half of the
    # peer link, and the reply is the task result.  Its pipe form opens no
    # port, which is why it is a separate verb an operator can find rather
    # than a flag on a page about listeners.
    "p2p": {"rpc": ["task.submit"], "danger": "write"},
    "vpn": {"rpc": ["vpn.status", "vpn.peers", "vpn.allocate", "vpn.routes",
                    "vpn.route", "vpn.ping"], "danger": "write"},
    "armory": {"rpc": ["armory.list", "armory.search", "armory.needs", "armory.versions",
                       "armory.resolve", "armory.import", "armory.install", "armory.remove",
                       "armory.run"], "danger": "write"},
    "alias": {"rpc": ["alias.list", "alias.add", "alias.remove", "alias.run"], "danger": "write"},
    "team-sync": {"rpc": ["team.sync"], "danger": ""},
    "migrate": {"rpc": ["task.submit"], "danger": "write"},
    "recon": {"rpc": ["forensics.survey", "pivot.map"], "danger": "write"},
    "domain-map": {"rpc": ["pivot.map"], "danger": ""},
    "suggest": {"rpc": ["attack.coverage"], "danger": ""},
    "stager": {"rpc": ["stager.generate"], "danger": "write"},
    "session": {"rpc": ["sessions.list"], "danger": ""},
    "chain": {"rpc": ["pivot.list", "task.chain"], "danger": ""},
    "alerts": {"rpc": ["alerts.list", "alerts.set"], "danger": ""},
    "persist": {"rpc": ["task.submit"], "danger": "write"},
    "unpersist": {"rpc": ["task.submit"], "danger": "write"},
    "creds-list": {"rpc": ["creds.list"], "danger": ""},
    "creds-search": {"rpc": ["creds.search"], "danger": ""},
    "creds-export": {"rpc": ["creds.export"], "danger": "destructive",
                     "reason": "exports credentials out of the engagement; the server audits it, "
                               "and a browser is not where a secret should land"},
    "persist-list": {"rpc": ["task.submit"], "danger": ""},
    "persist-verify": {"rpc": ["task.submit"], "danger": ""},
    "persist-migrate": {"rpc": ["task.submit"], "danger": "write"},
    "persist-health": {"rpc": ["task.submit"], "danger": ""},
    "persist-report": {"rpc": ["task.get"], "danger": ""},
    "evade-report": {"rpc": ["task.submit"], "danger": ""},
    "evade-profile": {"rpc": ["task.submit"], "danger": "write"},
    "evade-killswitch": {"rpc": ["task.submit"], "danger": "destructive"},
    "hygiene": {"rpc": ["task.submit"], "danger": "write"},
    "update": {"rpc": ["task.submit"], "danger": "write"},
    "keylog-file": {"rpc": ["task.submit"], "danger": ""},
    "tail": {"rpc": ["task.submit"], "danger": ""},
    "hash": {"rpc": ["task.submit"], "danger": ""},
    "registry": {"rpc": ["task.submit"], "danger": ""},
    "proc": {"rpc": ["task.submit"], "danger": ""},
    "proc-kill": {"rpc": ["task.submit"], "danger": "destructive"},
    "report": {"rpc": ["case.get", "forensics.report"], "danger": ""},
    "browse": {"rpc": ["task.submit"], "danger": ""},
    "screenshot": {"rpc": ["task.submit"], "danger": ""},
    "clipboard": {"rpc": ["task.submit"], "danger": ""},
    "windows": {"rpc": ["task.submit"], "danger": ""},
    "clipboard-watch": {"rpc": ["task.submit"], "danger": ""},
    "notifications-watch": {"rpc": ["task.submit"], "danger": ""},
    "screen-stream": {"rpc": ["task.submit"], "danger": ""},
    "wifi-profiles": {"rpc": ["task.submit"], "danger": ""},
    "browser-creds": {"rpc": ["task.submit"], "danger": "destructive",
                      "reason": "reads stored browser passwords; see creds-export"},
    "browser-cookies": {"rpc": ["task.submit"], "danger": "destructive",
                        "reason": "reads stored browser cookies; see creds-export"},
    "av-survey": {"rpc": ["task.submit"], "danger": ""},
    "usb-history": {"rpc": ["task.submit"], "danger": ""},
    "memory": {"rpc": ["task.submit"], "danger": ""},
    "triage": {"rpc": ["task.submit"], "danger": ""},
    "find": {"rpc": ["task.submit"], "danger": ""},
    "netinfo": {"rpc": ["task.submit"], "danger": ""},
    "policy": {"rpc": ["agents.policy"], "danger": "write"},
    "tag": {"rpc": ["agents.tag"], "danger": "write"},
    "artifact": {"rpc": ["artifact.list", "artifact.put", "artifact.get",
                         "artifact.remove", "artifact.push", "artifact.verify",
                         "artifact.policy"], "danger": "write"},
    "scan": {"rpc": ["task.submit"], "danger": "write"},
    "resolve": {"rpc": ["task.submit"], "danger": ""},
    "env": {"rpc": ["task.submit"], "danger": ""},
    "touch": {"rpc": ["task.submit"], "danger": ""},
    "panic": {"rpc": ["agents.panic"], "danger": "destructive"},
    # events.test is in the Go server and not in the reference server, so it
    # is listed and refused with the reason rather than hidden: the console
    # talks to both.
    "test-event": {"rpc": ["events.test"], "danger": "write",
                   "reason": "events.test is implemented by the Go server; the "
                             "reference server used by the tests does not answer it"},
    "attack": {"rpc": ["attack.coverage"], "danger": ""},
    "search": {"rpc": ["search.query"], "danger": ""},
    "transport": {"rpc": ["transport.get", "transport.list", "transport.set"], "danger": "write"},
    "creds-reuse": {"rpc": ["creds.reuse"], "danger": ""},
    "creds-path": {"rpc": ["creds.path"], "danger": ""},
    "exposure": {"rpc": ["exposure.paths"], "danger": ""},
    "rhythm": {"rpc": ["rhythm.get", "rhythm.fleet"], "danger": ""},
    "dwell": {"rpc": ["dwell.fleet", "dwell.host", "dwell.coverage"], "danger": ""},
    "silence": {"rpc": ["silence.add", "silence.list", "silence.remove"], "danger": "write"},
    "onboard": {"rpc": ["onboard.add", "onboard.list", "onboard.remove", "onboard.run"], "danger": "write"},
    "pivot-map": {"rpc": ["pivot.map"], "danger": ""},
    "artifact-verify": {"rpc": ["artifact.verify"], "danger": ""},
    "evade-posture": {"rpc": ["task.submit"], "danger": ""},
    "evade-shape": {"rpc": ["task.submit"], "danger": ""},
    "db": {"rpc": [], "danger": "",
           "reason": "the operator's local notebook: it works without a server"},
    "pin": {"rpc": [], "danger": "",
            "reason": "reads a certificate file on the operator's machine"},
}


# ---------------------------------------------------------------------------
# Which argument goes into which field of the RPC
# ---------------------------------------------------------------------------
#
# A form's field is a positional of the CLI (`agent`, `task_id`); the wire
# name is the server's (`id`, `task_id`).  They agree often enough to be
# tempting and not often enough to be guessed: `agents.tag` is `tags` on the
# wire, `server.quiet` is `on`, `search` sends `query`.  Sending `agent` where
# the server reads `id` does not fail loudly -- task.submit answers "unknown
# agent ''" and the console looks broken -- so each command declares its
# mapping here, and the test suite sends every one of them to the reference
# server and fails on a single error.
#
# `None` means the argument has no place in the RPC: `download`'s `local` is
# where the console writes the file it fetches, and a browser has no such
# file.  `"*"` means every field of the form goes to the wire under its own
# name (used where the CLI and the RPC already agree on every field).

ARG_MAP: Dict[str, Dict[str, Any]] = {
    "agents": {"*": True},
    "whoami": {},
    "operators": {},
    "stats": {},
    "alerts": {},
    "sessions": {},
    # `events.list` reads `after` (a cursor) and `limit`; without them the
    # page could only ever show the server's default page of events.
    "events": {"limit": "limit", "after": "after", "kind": "kind", "agent": "agent"},
    "health": {},
    "journal": {"agent": "id", "on": "journal", "off": "journal"},
    "audit": {"*": True},
    "queue": {"*": True},
    # `chat` takes the message as a repeated positional (`chat hello there`)
    # and sends it as `text`; the map said `None` for the field holding the
    # message, so the page drew a text box for a message it then dropped.
    "chat": {"message": "text", "to": "to", "operators": "operators",
             "limit": "limit"},
    "focus": {"agent": "id"},
    "claim": {"task_id": "task_id"},
    "assign": {"task_id": "task_id", "to": "to"},
    "release": {"task_id": "task_id"},
    # schedule.add reads the agent from `id` and refuses without it; the CLI's
    # `target` positional is the same thing under a different name.
    "schedule": {"target": "id", "kind": "kind", "every": "every", "args": "args"},
    "quiet": {"state": "on", "until": "until"},
    "freeze": {"state": "on", "seconds": "seconds", "note": "note"},
    "compare": {"a": "a", "b": "b"},
    "priority": {"task_id": "task_id", "priority": "priority"},
    "search": {"words": "query", "scope": "scope", "agent": "agent",
               "limit": "limit", "kind": "kind", "state": "state"},
    "info": {"agent": "id"},
    # `armory.run` posts the extension's own `args` object
    "run": {"agent": "id", "command": "name", "args": "args"},
    # `p2p` posts one task whose args name the half of the link this agent
    # runs: the action, and the host/port or pipe name it dials.
    # The task is `task.submit {id, kind: "p2p", args: {...}}`: three form
    # fields collapse into one object, which is the one place a plain
    # destination map cannot say what it means.  `args:` is the marker the
    # mapping code reads for it, and the fields it names are the args.
    "p2p": {"agent": "id", "action": "args:action", "host": "args:host",
            "port": "args:port", "name": "args:name"},
    "workflow": {"*": True},
    "task": {"agent": "id", "kind": "kind", "args": "args",
             "deadline": "deadline", "not_before": "not_before"},
    # `task.list` filters by agent, kind, state and limit
    "tasks": {"agent": "id", "limit": "limit", "kind": "kind", "state": "state",
              "trace": "trace"},
    "result": {"task_id": "task_id"},
    "cancel": {"task_id": "task_id"},
    "retry": {"task_id": "task_id"},
    # the client sends `jitter` with every sleep; the map dropped it, so the
    # page could not ask for a jitter and the beacon ran on its old one
    "sleep": {"agent": "id", "seconds": "sleep", "jitter": "jitter"},
    "kill": {"agent": "id"},
    "panic": {"agent": "id", "all": "all"},
    # the policy card has a state and a tag column, and `all` arms the fleet
    "policy": {"agent": "id", "sleep": "sleep", "jitter": "jitter",
               "obfuscate": "obfuscate", "state": "state", "tag": "tag",
               "all": "all"},
    # agents.tag wants a list of labels; a browser form gives one string, so
    # the console splits it -- the only place a value is transformed rather
    # than renamed.
    "tag": {"agent": "id", "labels": "tags:list", "remove": "remove",
            "replace": "replace", "match": "match", "state": "state"},
    "scan": {"agent": "id", "target": "args:host", "ports": "args:ports",
             "timeout_ms": "args:timeout_ms"},
    "find": {"agent": "id", "name": "args:name", "path": "args:path",
             "content": "args:content", "max": "args:max"},
    "netinfo": {"agent": "id"},
    "proc": {"agent": "id"},
    "proc-kill": {"agent": "id", "target": "args:target"},
    "registry": {"agent": "id", "key": "args:key", "hive": "args:hive",
                 "value": "args:value"},
    "browse": {"agent": "id", "path": "args:path", "max": "args:max"},
    # `file` is where the CLI writes the screenshot on the operator's own
    # disk; the beacon task takes no argument and the browser has no disk
    # to write to, so the field is drawn (the CLI takes it) and dropped.
    "screenshot": {"agent": "id", "file": None},
    "clipboard": {"agent": "id"},
    "clipboard-watch": {"agent": "id", "action": "args:action"},
    "notifications-watch": {"agent": "id", "action": "args:action"},
    "screen-stream": {"agent": "id", "frames": "args:frames", "fps": "args:fps"},
    "windows": {"agent": "id"},
    "wifi-profiles": {"agent": "id"},
    "av-survey": {"agent": "id"},
    "usb-history": {"agent": "id"},
    "memory": {"agent": "id", "pid": "args:pid"},
    "triage": {"agent": "id", "path": "args:path"},
    "env": {"agent": "id", "filter": "args:filter"},
    "touch": {"agent": "id", "path": "args:path"},
    "tail": {"agent": "id", "path": "args:path", "lines": "args:lines"},
    "hash": {"agent": "id", "path": "args:path"},
    "keylog-file": {"agent": "id", "path": "args:path", "seconds": "args:seconds"},
    "download": {"agent": "id", "remote": "name", "local": None},
    "upload": {"agent": "id", "local": "name", "remote": None},
    "artifact": {"*": True},
    "artifact-verify": {"name": "name"},
    "verify": {"agent": "id", "name": "name"},
    "resolve": {"agent": "id", "host": "args:host", "port": "args:port"},
    # Persistence is not one verb: `persist` names the mechanism (`method`),
    # the name it installs under, whether it hides, and whether it verifies
    # afterwards.  The page drew the host alone, so every persistence the
    # interface installed was the beacon's default method -- the one thing an
    # operator most needs to choose was not chooseable.
    "persist": {"agent": "id", "method": "args:method", "name": "args:name",
                "silent": "args:silent", "verify": "args:verify"},
    "unpersist": {"agent": "id", "method": "args:method"},
    "persist-list": {"agent": "id"},
    "persist-verify": {"agent": "id"},
    # a migration says where it comes from and where it goes
    "persist-migrate": {"agent": "id", "source": "args:from", "target": "args:to"},
    "persist-health": {"agent": "id"},
    # process migration: resume a pid, spawn a new one, or write to a path
    "migrate": {"agent": "id", "pid": "args:pid", "spawn": "args:spawn",
                "out": "args:out", "resume": "args:resume"},
    "rhythm": {"agent": "agent"},
    "creds-path": {"goal": "host"},
    "exposure": {"sensor": "many"},
    "dwell": {"agent": "agent", "coverage": "toggle", "sensor": "many"},
    "case": {"*": True},
    "dossier": {"*": True},
    "note": {"*": True},
    "hook": {"*": True},
    "approval": {"*": True},
    "canary": {"*": True},
    "baseline": {"*": True},
    "silence": {"*": True},
    "onboard": {"*": True},
    "hunt": {"*": True},
    "tag-rule": {"*": True},
    "attack": {"*": True},
    "suggest": {"*": True},
    "pivot": {"*": True},
    "vpn": {"*": True},
    "chain": {"*": True},
    "armory": {"*": True},
    "alias": {"*": True},
    # The server reads every one of these (`link/operator.go`, `stager.generate`)
    # and the CLI has a flag for each.  The page drew four and the other twelve
    # were unreachable: a store-backed or DNS stager -- a whole transport -- was
    # not something the interface could ask for.
    "stager": {"agent": "agent_id", "platform": "platform",
               "transport": "transport", "server": "server", "url": "url",
               "sha256": "sha256", "mode": "mode", "store": "store",
               "store_base": "store_base", "dns_domain": "dns_domain",
               "dns_resolver": "dns_resolver", "smtp_addr": "smtp_addr",
               "pop3_addr": "pop3_addr", "s3_endpoint": "s3_endpoint",
               "s3_region": "s3_region", "ws_path": "ws_path",
               "doh_url": "doh_url", "http_profile": "http_profile",
               "http_host_header": "http_host_header",
               # the id baked into the stager; the CLI spells it --agent-id
               "agent_id": "agent_id",
               # the offline mode carries the beacon inside the stager
               "payload": "payload"},
    "survey": {"agent": "id"},
    "forensics": {"agent": "id"},
    # `forensics.deadman` sends `{id, minutes}`; the page drew only the host,
    # so every deadman switch the interface armed was the server's default
    "deadman": {"agent": "id", "minutes": "minutes"},
    "vanish": {"agent": "id"},
    "wipe": {"*": True},
    "decommission": {"agent": "id"},
    "recon": {"agent": "id", "profile": "profile", "checks": "checks"},
    "domain-map": {"*": True},
    "creds-list": {"*": True},
    # the form draws all three and the map knew one, so `--kind` and `--agent`
    # were boxes that changed nothing
    "creds-search": {"query": "query", "kind": "kind", "agent": "agent"},
    "creds-reuse": {"*": True},
    "workflow": {"*": True},
    "keys": {"*": True},
    "tokens": {"*": True},
    "rotate": {"*": True},
    "otp": {"*": True},
    "team-sync": {},
    "handover": {},
    "inbox": {"*": True},
    # The evasion knobs are the feature: a sandbox factor, a night factor, a
    # padding interval.  Each is posted inside the task's `args`, and the page
    # drew none of them -- so every profile the interface sent was the
    # beacon's own defaults.
    "evade-profile": {"agent": "id", "base": "args:base",
                      "busy_start": "args:busy_start",
                      "busy_end": "args:busy_end", "busy_factor": "args:busy_factor",
                      "night_factor": "args:night_factor",
                      "weekend_factor": "args:weekend_factor"},
    "evade-shape": {"agent": "id", "mode": "args:mode", "size": "args:size",
                    "pad_every": "args:pad_every", "reorder": "args:reorder"},
    "evade-killswitch": {"agent": "id", "file": "args:file",
                         "registry": "args:registry",
                         "at": "args:at", "uptime": "args:uptime",
                         "marker": "args:marker",
                         "note": "args:note", "clear": "args:clear"},
    "evade-posture": {"agent": "id", "silence": "args:silence_on_sandbox",
                      "slow": "args:slow_on_sandbox",
                      "virtual_factor": "args:virtual_factor",
                      "sandbox_factor": "args:sandbox_factor",
                      "lab_factor": "args:lab_factor",
                      "developer_factor": "args:developer_factor",
                      "jitter_bonus": "args:jitter_bonus"},
    "update": {"agent": "id", "path": "args:path", "sha256": "args:sha256"},
    "batch": {"*": True},
    "report": {"agent": "id", "all": "all", "limit": "limit"},
    "test-event": {"*": True},
    # transport.get reads the agent from `target`; transport.set reads it from
    # `agent`.  One command, two shapes, so the page names the RPC and the
    # map names both spellings.
    "transport": {"target": "agent", "primary": "primary", "fallback": "fallback:list",
                  "front": "front", "inspect": "inspect",
                  "http_path": "http_path", "ws_path": "ws_path"},
    "batch": {"param": "args", "no_wait": "no_wait", "timeout": "timeout"},
    "persist-report": {"agent": "id"},
    "watch": {"*": True},
    # `cleanup` has no positional: the host comes from `--filter`, and `--what`
    # is the list of trace families
    "cleanup": {"filter": "id", "what": "what:list"},
    "scrub": {"agent": "id", "what": "what:list", "dry_run": "dry_run"},
    "hygiene": {"agent": "id", "memory": "args:memory", "copy": "args:copy",
                "name": "args:name", "cwd": "args:cwd",
                "clean_env": "args:clean_env", "ppid": "args:ppid"},
    "evade-report": {"agent": "id"},
    "session": {"*": True},
    "pivot-map": {"*": True},
}


# The groups whose sub-commands are the real commands.  The CLI declares them
# as `hunt <sub>` with the sub-parser carrying the flags, so the browser needs
# the sub-command too: `hunt.add` has a value and a label, `hunt` has neither.
SUBCOMMANDS: Dict[str, Dict[str, Dict[str, Any]]] = {
    "hunt": {
        "list": {"rpc": ["hunt.list"], "args": {"--query": "query", "--kind": "kind"}},
        "add": {"rpc": ["hunt.add"], "danger": "write",
                "args": {"--kind": "kind", "--value": "value",
                         "--label": "label", "--note": "note", "--source": "source"},
                "required": ["--value"]},
        "remove": {"rpc": ["hunt.remove"], "danger": "write", "args": {"id": "id"}},
        "sweep": {"rpc": ["hunt.sweep"], "danger": "write",
                  "args": {"--agent": "agent", "--all": "all",
                           "--filter": "filter", "--roots": "roots"}},
    },
    "case": {
        "list": {"rpc": ["case.list"], "args": {}},
        "show": {"rpc": ["case.get"], "args": {"id": "id"}},
        "create": {"rpc": ["case.create"], "danger": "write",
                   "args": {"title": "title", "--notes": "notes"}},
        "add": {"rpc": ["case.add"], "danger": "write",
                "args": {"id": "id", "--kind": "kind", "--ref": "ref",
                         "--sha256": "sha256", "--agent": "agent", "--task": "task",
                         "--note": "note"},

                # the server refuses an artefact with no reference, and there
                # is nothing sensible to invent for it
                "required": ["--ref"]},
        "close": {"rpc": ["case.close"], "danger": "write",
                  "args": {"id": "id", "--note": "note"}},
    },
    "queue": {
        "hold": {"rpc": ["queue.hold"], "danger": "write",
                 "args": {"agent": "agent", "--seconds": "seconds",
                          "--reason": "reason"}},
        "release": {"rpc": ["queue.release"], "danger": "write",
                    "args": {"agent": "agent"}},
        "holds": {"rpc": ["queue.holds"], "args": {}},
    },
    # `keys rotate` can rotate the running server key and write the new one
    # to a file; the page drew three boxes and the map knew none
    "keys": {"rotate": {"rpc": ["keys.rotate"], "danger": "write",
                        "args": {"target": "target", "rotate_psk": "rotate_psk",
                                 "rotate_psk_file": "rotate_psk_file"}}},
    "tokens": {
        "list": {"rpc": ["tokens.list"], "args": {}},
        "rotate": {"rpc": ["tokens.rotate"], "danger": "write",
                   "args": {"operator": "operator", "--role": "role",
                            "--scope": "scopes", "--expires": "expires",
                            "rotate_token": "rotate_token",
                            "rotate_token_file": "rotate_token_file"}},
    },
    "approval": {
        "list": {"rpc": ["approval.list"], "args": {"--state": "state"}},
        "show": {"rpc": ["approval.get"], "args": {"id": "id"}},
        "request": {"rpc": ["approval.request"], "danger": "write",
                    "args": {"kind": "kind", "--agent": "agent", "--reason": "reason"}},
        "approve": {"rpc": ["approval.approve"], "danger": "write",
                    "args": {"id": "id", "--note": "note"}},
        # approval.deny is refused by the same call as approve: the answer
        # is the same field and the server audits which way it went.
        "deny": {"rpc": ["approval.deny"], "danger": "write",
                 "args": {"id": "id", "--note": "note"}},
    },
    "canary": {
        # `canary list --agent` filters by host; the map said nothing and the
        # page drew the box anyway
        "list": {"rpc": ["canary.list"], "args": {"--agent": "agent"}},
        "show": {"rpc": ["canary.get"], "args": {"id": "id"}},
        # the server chooses where the file goes (`agent` + `label` are the
        # whole payload); `--path`/`--kind` on the CLI are for the local files
        # it writes, not fields the RPC reads
        "plant": {"rpc": ["canary.plant"], "danger": "write",
                  "args": {"--agent": "agent", "--label": "label", "--note": "note"}},
        # `canary_check` posts `agent`, `all` and any `**filters` it is given
        "check": {"rpc": ["canary.check"], "args": {"id": "id", "--agent": "agent",
                                                   "--all": "all", "--filter": "filter"}},
        "remove": {"rpc": ["canary.remove"], "danger": "destructive", "args": {"id": "id"}},
    },
    "baseline": {
        "list": {"rpc": ["baseline.list"], "args": {"--agent": "agent",
                                                        "--state": "state"}},
        "add": {"rpc": ["baseline.add"], "danger": "write",
                "args": {"--agent": "agent", "path": "path", "--label": "label",
                         "--note": "note"}},
        "remove": {"rpc": ["baseline.remove"], "danger": "write", "args": {"id": "id"}},
        "check": {"rpc": ["baseline.check"], "args": {"--agent": "agent",
                                                          "--wait": "wait"}},
    },
    "dossier": {
        "list": {"rpc": ["dossier.list"], "args": {}},
        "show": {"rpc": ["dossier.get"], "args": {"agent": "id"}},
    },
    "note": {
        "list": {"rpc": ["note.list"], "args": {"--agent": "agent"}},
        "add": {"rpc": ["note.add"], "danger": "write",
                "args": {"--agent": "agent", "text": "text"}},
        "show": {"rpc": ["note.show"], "args": {"id": "id"}},
        "remove": {"rpc": ["note.remove"], "danger": "destructive", "args": {"id": "id"}},
    },
    "hook": {
        "list": {"rpc": ["hook.list"], "args": {}},
        "add": {"rpc": ["hook.add"], "danger": "write",
                "args": {"url": "url", "--kinds": "kinds", "--secret": "secret"}},
        "remove": {"rpc": ["hook.remove"], "danger": "destructive", "args": {"id": "id"}},
        "test": {"rpc": ["hook.test"], "args": {"id": "id"}},
    },
    "otp": {
        "status": {"rpc": ["operator.otp.status"], "args": {}},
        "rotate": {"rpc": ["operator.otp.rotate"], "danger": "write",
                   "args": {"--operator": "operator", "--issuer": "issuer"}},
        "remove": {"rpc": ["operator.otp.remove"], "danger": "destructive",
                   "args": {"--operator": "operator"}},
        "code": {"rpc": [], "danger": "",
                 "reason": "computes a TOTP code from a secret on the operator's own "
                           "machine; the server never sees it"},
    },
    "silence": {
        "list": {"rpc": ["silence.list"], "args": {}},
        "add": {"rpc": ["silence.add"], "danger": "write",
                "args": {"agent": "agent", "--seconds": "seconds",
                         "--cooldown": "cooldown"}},
        "remove": {"rpc": ["silence.remove"], "danger": "destructive", "args": {"id": "id"}},
    },
    "onboard": {
        "list": {"rpc": ["onboard.list"], "args": {}},
        # A playbook without stages welcomes nobody (the server's own words),
        # and stages are a JSON list -- a form field, not a sentence.
        "add": {"rpc": ["onboard.add"], "danger": "write",
                "args": {"name": "name", "stages": "stages", "--tag": "tag",
                         "--prefix": "prefix", "--repeat": "repeat",
                         "--cooldown": "cooldown"},
                "required": ["name", "stages"]},
        "remove": {"rpc": ["onboard.remove"], "danger": "destructive", "args": {"id": "id"}},
        "run": {"rpc": ["onboard.run"], "danger": "write",
                "args": {"id": "id", "agent": "agent"}},
    },
}


# Commands that exist in the CLI but whose RPC is none of a browser's
# business, or that need a local file.  Every one of them is a decision.
NOT_RUNNABLE = ("rpc", "clean", "creds-export", "db", "pin", "browser-creds", "browser-cookies",
                "test-event", "batch",
                # `otp code` computes a TOTP from a secret on the operator's
                # own disk and never speaks to the server; a browser form
                # would be a box to paste a seed into, which is worse.
                "otp.code")


# ---------------------------------------------------------------------------
# Walking the tree
# ---------------------------------------------------------------------------

_SKIP_OPTIONS = {"-h", "--help"}

# The CLI's own terminal, not the protocol's: how long it waits, whether it
# asks before it acts, how it prints.  A browser form has none of that state.
_CLI_ONLY = {"json", "quiet", "verbose", "timeout", "wait", "yes", "no-input",
             "color", "config", "out", "file", "chunk", "follow", "raw",
             # fan-out flags: the CLI itself decides which agents or which
             # extension to hand the call to, and the RPC never sees them
             "group", "agents", "filter", "idem", "cap",
             # `run --source` says which shelf an alias came from; the RPC
             # takes the extension's name and args, not its provenance
             "source",
             # `run --kind` picks which RPC to send (armory vs alias), and
             # `update --sha256` is checked before the file is uploaded
             "kind_flag",
             # `artifact`'s wire bytes: the CLI reads them from --file, the
             # browser sends them in the body (see build())
             "data", "eof", "offset"}


def _subparsers(parser: argparse.ArgumentParser):
    for action in parser._actions:                      # noqa: SLF001 - argparse has no API
        if hasattr(action, "_name_parser_map"):
            return action
    return None


def _options(parser: argparse.ArgumentParser) -> List[Option]:
    out: List[Option] = []
    for action in parser._actions:                      # noqa: SLF001
        if not action.option_strings:
            continue
        if any(o in _SKIP_OPTIONS for o in action.option_strings):
            continue
        name = action.option_strings[0]
        kind = "flag" if action.nargs == 0 else "value"
        choices = [str(c) for c in (action.choices or [])]
        if choices:
            kind = "choice"
        out.append(Option(
            name=name,
            dest=action.dest,
            kind=kind,
            choices=choices,
            default=action.default,
            metavar=action.metavar or "",
            help=(action.help or "").strip(),
            required=bool(getattr(action, "required", False)),
        ))
    return out


def _args(parser: argparse.ArgumentParser) -> List[Arg]:
    out: List[Arg] = []
    for action in parser._actions:                      # noqa: SLF001
        if action.option_strings or not action.dest or action.dest == "help":
            continue
        if hasattr(action, "_name_parser_map"):
            continue
        if action.dest == "action":
            continue
        choices = [str(c) for c in (action.choices or [])]
        out.append(Arg(
            dest=action.dest,
            nargs=action.nargs if isinstance(action.nargs, str) else
            (str(action.nargs) if action.nargs not in (None, 1) else None),
            choices=choices,
            help=(action.help or "").strip(),
            required=action.nargs not in ("?", "*"),
        ))
    return out


def build(parser: argparse.ArgumentParser) -> List[Command]:
    """Walk the CLI's own parser tree into the catalogue."""
    top = _subparsers(parser)
    if top is None:
        return []
    groups: Dict[str, str] = {k: v for k, v in getattr(top, "_choices_actions", []) and
                              {} or {}}        # argparse does not expose sections; see below
    # argparse keeps sub-command help in the pseudo-action's `.choices_actions`,
    # in declaration order, and the help string is mirrored there.  Use it as
    # the order and the fallback help.
    order: List[str] = [a.dest for a in getattr(top, "_choices_actions", [])]
    helps: Dict[str, str] = {a.dest: (a.help or "").strip()
                             for a in getattr(top, "_choices_actions", [])}
    commands: List[Command] = []
    for name, sub in top.choices.items():
        nested = _subparsers(sub)
        declared = SUBCOMMANDS.get(name)
        scheme = SCHEMES.get(name, {})
        blocked = name in NOT_RUNNABLE
        reason = scheme.get("reason", "") if scheme else ""
        if not scheme:
            reason = ("no browser form is declared for this command; it exists in the "
                      "console and runs there")
        if blocked and not reason:
            reason = "deliberately not exposed in the browser"

        if declared:
            # A group is a menu of commands, not a command: `hunt` alone sends
            # nothing.  Each sub-command becomes its own entry with its own
            # arguments, so the browser shows `hunt.add --kind --value` and not
            # a text box labelled "action".
            # The group's calls are listed for the API's readers only: a
            # group is still not runnable (it is a menu), so the page must
            # name the sub-command it wants (`case.close`) and never the
            # group.
            calls, danger = [], ""
            for entry in declared.values():
                for call in entry.get("rpc", []):
                    if call not in calls:
                        calls.append(call)
                if entry.get("danger") == "destructive":
                    danger = "destructive"
                elif entry.get("danger") == "write" and danger == "":
                    danger = "write"
            commands.append(Command(
                path=name, group=_group_of(name), help=helps.get(name, ""),
                args=_args(sub), options=_options(sub),
                subcommands=list(nested.choices) if nested is not None else [],
                runnable=False,
                reason=("a group: pick a sub-command ("
                        + ", ".join(sorted(declared)) + ")"),
                rpc=calls, danger=danger, argmap={},
            ))
            for label in (nested.choices if nested is not None else {}):
                if label not in declared:
                    commands.append(Command(
                        path=f"{name}.{label}", group=_group_of(name),
                        help=f"{helps.get(name, '')} · {label}",
                        args=_args(nested.choices[label]),
                        options=_options(nested.choices[label]),
                        subcommands=[], runnable=False,
                        reason=f"no declaration for {name}.{label}; add one to SUBCOMMANDS",
                        rpc=[], danger="", parent=name, subcommand=label,
                    ))
                    continue
                entry = declared[label]
                commands.append(Command(
                    path=f"{name}.{label}", group=_group_of(name),
                    help=f"{helps.get(name, '')} · {label}",
                    args=_args(nested.choices[label]),
                    options=_options(nested.choices[label]),
                    # a sub-command is blocked the same way its parent is;
                    # `otp.code` computes locally and sends nothing
                    subcommands=[], runnable=not (blocked or f"{name}.{label}" in NOT_RUNNABLE),
                    reason=(reason if blocked else
                            "computes locally; it never reaches the server" if
                            f"{name}.{label}" in NOT_RUNNABLE else ""),
                    rpc=list(entry.get("rpc", [])),
                    danger=entry.get("danger", ""),
                    argmap=dict(entry.get("args", {})),
                    required=list(entry.get("required", [])),
                    parent=name, subcommand=label,
                ))
            continue

        commands.append(Command(
            path=name,
            group=_group_of(name),
            help=helps.get(name, ""),
            args=_args(sub),
            options=_options(sub),
            subcommands=list(nested.choices) if nested is not None else [],
            runnable=bool(scheme) and not blocked,
            reason=reason,
            rpc=list(scheme.get("rpc", [])),
            danger=scheme.get("danger", ""),
            argmap=dict(ARG_MAP.get(name, {})),
        ))
    # The CLI's `artifact put` reads its bytes from a local file
    # (client.artifact_upload), so the parser declares --file and no byte
    # field; the browser's bytes arrive in the request body instead.
    # Declare the wire fields here so the catalogue -- which validates
    # what the console sends -- is the thing that says artifact.put
    # carries {name, data, eof, offset}.  They ride in _CLI_ONLY: no form draws a
    # text box for binary data, and the loot page's sends keep naming
    # only the fields the store reads.  Args, not options: the CLI has no
    # such flags, and test_every_flag_in_the_catalogue_exists_in_the_cli
    # is right to refuse invented ones.
    for command in commands:
        if command.path == "artifact":
            command.args.append(Arg(
                dest="data", required=False,
                help="the bytes artifact.put stores; the CLI reads --file instead"))
            command.args.append(Arg(
                dest="eof", required=False,
                help="this chunk ends the artifact (a one-shot put ends it)"))
            command.args.append(Arg(
                dest="offset", required=False,
                help="byte offset of this chunk in a chunked put (0 starts a "
                     "fresh upload); a one-shot put omits it"))
    # Declaration order, then anything the pseudo-actions did not name.
    counts: Dict[str, int] = {}
    for command in commands:
        if not command.parent:
            counts[command.path] = counts.get(command.path, 0) + 1
    def sort_key(command):
        base = order.index(command.path) if command.path in order else len(order) + 1
        return (base, command.path)
    commands.sort(key=sort_key)
    return commands


# The groups are the sections `umbra --help` prints.  The CLI declares the
# sub-parsers in one flat list, so the section a command belongs to is not in
# the parser tree; it is here, once, and a command with no entry is "other".
_GROUPS = {
    "Session": ["agents", "whoami", "operators", "info", "touch", "env", "sessions",
                "events", "alerts", "watch"],
    "Team": ["chat", "focus", "claim", "assign", "inbox", "handover", "team-sync",
             "operators", "approval", "case", "note", "report", "dossier"],
    "Tasks": ["task", "tasks", "result", "cancel", "retry", "batch", "queue", "hold",
              "release", "priority", "workflow", "chain", "journal"],
    "Targets": ["proc", "proc-kill", "registry", "tail", "hash", "browse", "screenshot",
                "clipboard", "clipboard-watch", "notifications-watch", "screen-stream", "windows", "wifi-profiles",
                "usb-history", "memory", "triage", "find", "netinfo", "av-survey",
                "browser-creds", "keylog-file", "scan", "recon", "domain-map", "migrate",
                "persist", "unpersist", "persist-list", "persist-verify", "persist-migrate",
                "persist-health", "persist-report"],
    "Pivot": ["pivot", "p2p", "vpn", "armory", "alias", "run", "stager", "session",
              "suggest"],
    "Credentials": ["creds-list", "creds-search", "creds-export"],
    "Defence": ["hunt", "baseline", "canary", "silence", "onboard", "tag-rule", "tag",
                "policy", "health", "compare", "hygiene", "clean", "scrub"],
    "Engagement": ["freeze", "wipe", "vanish", "forensics", "survey", "verify", "cleanup",
                   "deadman", "decommission", "evade-report", "evade-profile",
                   "evade-killswitch", "artifact", "download", "upload", "approval"],
    "Server": ["stats", "quiet", "keys", "tokens", "rotate", "otp", "audit", "update",
               "rpc", "db", "pin", "schedule"],
}
_GROUP_OF = {cmd: group for group, names in _GROUPS.items() for cmd in names}


def _group_of(name: str) -> str:
    return _GROUP_OF.get(name, "Other")


def wire_of(command: Command, dest: str):
    """The destination of one form field, or None when the form does not send it.

    Both spellings of a declaration are read, the way `to_wire` reads them, and
    a `args:name` target means the field is sent -- as a member of the call's
    `args` object rather than at its top level.  Asking this question in one
    place is what keeps the page and the call in step: a field the page draws
    and this function hides is a field that would be dropped silently.
    """
    argmap = command.argmap
    if argmap.get("*"):
        return dest
    return argmap.get(dest, argmap.get("--" + dest, None))


def sent_fields(command: Command) -> List[str]:
    """The form destinations this command actually puts on the wire.

    A command's argparse carries more than the RPC reads: `--timeout`, `--wait`
    and `--yes` are the CLI waiting on its own terminal, and `--json` is how it
    prints.  A browser has no terminal to wait on, so drawing those fields
    asks the operator for values that change nothing.  The page draws only
    what the map keeps.
    """
    dests = [a.dest for a in command.args] + [o.dest for o in command.options]
    if command.argmap.get("*"):
        return [d for d in dests if d not in _CLI_ONLY]
    kept = []
    for dest in dests:
        target = wire_of(command, dest)
        # A name in `_CLI_ONLY` is the CLI's own -- unless this command's map
        # names it as a field of the call.  `source` is which shelf an alias
        # came from for `run`, and the host a migration starts on for
        # `persist-migrate`; the flag is the same word and the meaning is not.
        if dest in _CLI_ONLY and target is None:
            continue
        if target not in (None, ""):
            kept.append(dest)
    return kept


# Wrapper verb -> task kind, for every CLI command whose whole job is one
# beacon task. `task` itself is not here: it carries its kind as a field.
TASK_KINDS = {
    "browse": "find",
    "proc": "ps",
    "proc-kill": "proc.kill",
    "screenshot": "screenshot",
    "clipboard": "clipboard",
    "clipboard-watch": "clipboard.watch",
    "notifications-watch": "notifications.watch",
    "screen-stream": "screen.stream",
    "windows": "window.list",
    "wifi-profiles": "wifi.profiles",
    "browser-creds": "browser.creds",
    "browser-cookies": "browser.cookies",
    "av-survey": "av.survey",
    "usb-history": "usb.history",
    "memory": "proc.memory",
    "triage": "triage",
    "find": "find",
    "netinfo": "netinfo",
    "registry": "registry",
    "scan": "scan",
    "resolve": "resolve",
    "env": "env",
    "touch": "touch",
    "tail": "tail",
    "hash": "hash",
    "keylog-file": "keylog.file",
    "persist": "persist",
    "unpersist": "unpersist",
    "persist-list": "persist.list",
    "persist-verify": "persist.verify",
    "persist-migrate": "persist.migrate",
    "persist-health": "persist.health",
    "migrate": "inject",
    "update": "update",
    "p2p": "p2p",
    "evade-posture": "evade.posture",
    "evade-profile": "evade.profile",
    "evade-shape": "evade.shape",
    "evade-killswitch": "evade.killswitch",
    "decommission": "decommission",
    "evade-report": "evade.report",
}


def to_wire(command: Command, values: Dict[str, Any]) -> Dict[str, Any]:
    """The form's fields as the RPC's fields, and nothing else.

    A field the map does not name is dropped rather than passed through: the
    server ignores what it does not read, so a typo would be silent, and a
    silent typo in `agents.tag` is a rule that tagged nothing.  `"*"` means
    the two namespaces are the same and every field goes through unchanged.
    """
    # `required` is declared the way the CLI spells it (`--value`); the form
    # sends the destination (`value`).  Both spellings name the field.
    missing = [name for name in command.required
               if values.get(name) in (None, "") and values.get(name.lstrip("-")) in (None, "")]
    if missing:
        raise ValueError(f"{command.path} needs {', '.join(missing)}")
    argmap = command.argmap
    if argmap.get("*"):
        return dict(values)
    # The declarations are written the way the CLI spells them (`--agent`),
    # and the browser form knows only the argparse destination (`agent`).
    # Both are the same field, and reading only the first spelling is how
    # `canary.plant` was posted with no host and the server answered "a canary
    # needs the host it is planted on" from a form that had asked for one.
    lookup: Dict[str, Any] = dict(argmap)
    for key, target in argmap.items():
        if key.startswith("--"):
            lookup.setdefault(key[2:], target)
    out: Dict[str, Any] = {}
    for key, value in values.items():
        if key not in lookup:
            continue
        wire = lookup[key]
        if wire is None or value in (None, ""):
            continue
        if wire.endswith(":list"):
            wire = wire[:-5]
            out[wire] = [part.strip() for part in str(value).split(",") if part.strip()]
            continue
        # `args:` means the field is a member of the RPC's `args` object, not a
        # top level field of it: `p2p` posts one task whose args carry the
        # action and the address or the pipe name.
        if wire.startswith("args:"):
            member = wire[5:]
            # a zero port and an empty host are the CLI's defaults, not
            # instructions: the agent decides what an absent key means, and a
            # key that says "0" is not absent
            if value in (None, "", 0):
                continue
            out.setdefault("args", {})[member] = value
            continue
        out[wire] = value
    # `kind` is not a form field of a task wrapper: the verb is the kind.
    # The table is read off the CLI's own dispatch -- `proc` runs `ps`,
    # `browse` runs `find`, `windows` runs `window.list`, `migrate` runs
    # `inject` -- and task.submit reads {id, kind, args}, so a wrapper that
    # posted its fields flat with no kind queued a task of kind '' and the
    # server refused it. `migrate` also fixes the mode the CLI fixes, and
    # `proc-kill`'s one target becomes the pid or the name the kind reads.
    kind = TASK_KINDS.get(command.path)
    if kind:
        out["kind"] = kind
    if command.path == "migrate":
        out.setdefault("args", {})["mode"] = "migrate"
    if command.path == "proc-kill":
        task_args = out.setdefault("args", {})
        target = str(task_args.pop("target", "")).strip()
        if target.isdigit():
            task_args["pid"] = int(target)
        elif target:
            task_args["name"] = target
    if command.path == "hygiene":
        # The CLI picks the kind by what was asked: any process option
        # makes it hygiene.process, --memory (or nothing) the memory
        # report.  The flag rides inside args only until here.
        task_args = out.setdefault("args", {})
        memory = bool(task_args.pop("memory", False))
        out["kind"] = "hygiene.memory" if memory or not task_args else "hygiene.process"
    return out


def schemes_missing(commands: List[Command]) -> List[str]:
    """Commands with no declaration anywhere: the test that keeps this honest."""
    missing = [c.path for c in commands
               if not c.parent and c.path not in SCHEMES]
    for command in commands:
        if not command.runnable or command.parent:
            continue
        declared = set(ARG_MAP.get(command.path, {}))
        if command.required:
            continue
        if "*" in declared:
            continue
        for arg in command.args:
            if arg.dest not in declared:
                missing.append(f"{command.path}.{arg.dest}")
    return missing
