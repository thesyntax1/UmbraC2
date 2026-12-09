"""What sees a task: the protocol's kinds against the pack's coverage table.

The console has two halves that never met.  One is the set of things an
operator can send to a host.  The other is `defense/COVERAGE.md`, a table of
what the detection pack can see, kind by kind.  They are built from the same
contract -- the kinds in `docs/PROTOCOL.md` are what `task submit --kind`
accepts -- and until now nobody had put them side by side.  So an operator
about to run a shell had to leave the console, open a markdown file, find a
row, and work out from it whether the rule had anywhere to run.

This module does that join, and nothing else.  For every kind in the
protocol it answers:

  * what the pack says about it (covered, partial, blind, out of scope), and
    the rule and the log that verdict rests on;
  * whether that rule can actually be deployed -- a Sigma rule that renders to
    four targets is a different thing from "no rule file";
  * what to do about it when the answer is "nothing sees this";
  * and how to send it from here, because a page that tells you a call is
    blind and not how to make it is a page you close.

Why this is a module and not forty lines in the server
------------------------------------------------------
The two sides are keyed differently.  The pack classifies *task kinds*
(`shell`, `inject`, `persist.migrate`); the console runs *commands*, and a
command's RPC (`task.submit`) is not the kind it will carry.  Any attempt to
join on the RPC produces silence: the first version of this file did that and
reported 151 of 154 commands as "unclassified", which is exactly the kind of
quiet wrong answer the coverage document exists to prevent.

The honest join is on the kind, which is the thing both sides name.  A kind
the console can send is one the `task` command's `--kind` accepts -- every
one of them, since the value is free-form on the wire -- so "how do I send
this" has an answer for all of them, and the page says which.

The verdicts are not re-decided here.  This module reads the table that
`coverage.py` already owns -- the same table `defense/COVERAGE.md` is
generated from -- so the console and the document cannot disagree.
"""

from __future__ import annotations

import os
import sys
from typing import Any, Dict, List, Optional

# The pack's tools are a script directory, not a package.  The import happens
# once, at module load, so a missing `defense/` is a loud start-up failure and
# not a page that quietly says "no verdict" for a hundred rows.
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_TOOLS = os.path.join(ROOT, "defense", "tools")

if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)

import coverage as _coverage  # noqa: E402  (path first, then the import)


# ---------------------------------------------------------------------------
# What to do about a row
# ---------------------------------------------------------------------------

# The advice is keyed by verdict, not by kind, because the advice is the same
# for every blind row: if nothing records the act, the answer is to arrange
# for something to record it.  The cheap arrangement differs per deployment,
# and inventing one here would be a lie dressed as a recommendation.
ADVICE: Dict[str, Dict[str, str]] = {
    "covered": {
        "action": "run it",
        "why": "the pack has a rule for this and the rule has somewhere to run",
    },
    "partial": {
        "action": "run it, and read the alert as a fragment",
        "why": "the pack sees part of the act; the rest is a gap the alert will not name",
    },
    "blind": {
        "action": "arrange telemetry first, or accept that it is silent",
        "why": "no stock host records this act; the alert will not come because there is nothing to alert on",
    },
    "out-of-scope": {
        "action": "nothing to see",
        "why": "this is not an act on a target: it configures the session or reads the server's own state",
    },
    "unclassified": {
        "action": "classify it before you run it",
        "why": "the protocol has this kind and the coverage table has never seen it, so nobody has decided what sees it",
    },
}

# The order a page should sort by: the dangerous end first, because the rows
# an operator most needs to read are the ones where nothing is watching.
ORDER = ["unclassified", "blind", "partial", "covered", "out-of-scope"]


def _deployable(rule: str) -> str:
    """`coverage.deployable`, with the em dash turned into an empty string.

    A row that names no rule should say nothing rather than say "—": the page
    draws absence as absence, and a table cell containing an em dash is a
    claim that somebody looked.
    """
    if not rule or rule == "—":
        return ""
    return _coverage.deployable(rule)


def row(kind: str) -> Dict[str, Any]:
    """One kind, joined with what the pack says about it."""
    verdict = _coverage.COVERED.get(kind)
    if verdict is None:
        return {
            "kind": kind,
            "verdict": "unclassified",
            "rule": "",
            "source": "",
            "deployable": "",
            "why": ADVICE["unclassified"]["why"],
            "action": ADVICE["unclassified"]["action"],
            "how": _how_to_send(kind),
        }
    status, rule, source, why = verdict
    return {
        "kind": kind,
        "verdict": status,
        "rule": "" if rule == "—" else rule,
        "source": "" if source == "—" else source,
        "deployable": _deployable(rule),
        "why": why,
        "action": ADVICE.get(status, ADVICE["unclassified"])["action"],
        "how": _how(kind),
        "detail": rule_detail("") if rule == "—" else rule_detail(rule),
    }


# ---------------------------------------------------------------------------
# How to send it from the console
# ---------------------------------------------------------------------------

def _how_to_send(kind: str) -> Dict[str, str]:
    """The command, the call and the one field that makes it this kind.

    Every protocol kind is reachable: `task` sends `--kind` free-form, which is
    the escape hatch the protocol itself has.  The direct calls are listed too
    when the console has one, because `forensics.timeline` is a nicer way to
    ask for a timeline than a `task --kind` with a hand-built args object.
    """
    return {
        "command": "task",
        "rpc": "task.submit",
        "args": f'{{"kind": "{kind}"}}',
    }


_DIRECT = {
    # kinds the console has a dedicated call for, so the page can say so
    "canary.plant": ("canary", "canary.plant", "plant"),
    "canary.check": ("canary", "canary.check", "check"),
}


def _how(kind: str) -> Dict[str, str]:
    direct = _DIRECT.get(kind)
    if direct:
        command, rpc, sub = direct
        return {"command": f"{command} {sub}", "rpc": rpc, "args": "{}"}
    return _how_to_send(kind)


# ---------------------------------------------------------------------------
# The table
# ---------------------------------------------------------------------------

def kinds() -> List[Dict[str, Any]]:
    """Every kind the protocol names, in the order a reader wants them.

    The list comes from `coverage.protocol_kinds()` -- read out of
    `docs/PROTOCOL.md`, not copied -- so a kind added to the contract appears
    here as `unclassified` on the next start rather than never.
    """
    out = [row(kind) for kind in _coverage.protocol_kinds()]
    out.sort(key=lambda r: (ORDER.index(r["verdict"]), r["kind"]))
    return out


def summary(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The counts, and the sentence a page puts above them."""
    counts: Dict[str, int] = {}
    for item in rows:
        counts[item["verdict"]] = counts.get(item["verdict"], 0) + 1
    total = len(rows)
    covered = counts.get("covered", 0)
    partial = counts.get("partial", 0)
    silent = counts.get("blind", 0) + counts.get("unclassified", 0)
    return {
        "total": total,
        "counts": counts,
        "silent": silent,
        "covered": covered,
        "partial": partial,
        "sentence": (
            f"{total} task kinds. {covered} have a rule in the pack that would fire, "
            f"{partial} have a rule that sees a fragment, and {silent} have nothing at "
            f"all -- not a missed alert, but no log to alert on."
            if total else "the protocol names no task kinds"
        ),
    }


# ---------------------------------------------------------------------------
# The rule a verdict names, as a file a deployment can run
# ---------------------------------------------------------------------------
#
# A verdict says "umbra_process_injection sees this".  An operator who wants to
# act on that sentence needs the rule itself: its title, its level, the log it
# reads, the ATT&CK tags it claims, and the rendered queries that are ready to
# paste into four products.  That is all read here, from the files, so what the
# page shows and what CI renders are the same bytes.

def _sigma_files(rule: str) -> List[str]:
    """The Sigma files a verdict's rule name refers to.

    A verdict can name one rule (`umbra_process_injection`), a family with a
    star (`umbra_persistence_*`), or the memory set (`UmbraC2_*`), which has
    no Sigma file at all.  All three appear in the table, so all three have to
    resolve to something honest -- and none of them may resolve to a file that
    is not there.
    """
    if not rule or rule == "—":
        return []
    sigma = _coverage.SIGMA
    if not os.path.isdir(sigma):
        return []
    names = []
    if rule.endswith("*"):
        stem = rule.rstrip("*")
        names = [f for f in sorted(os.listdir(sigma))
                 if f.startswith(stem) and f.endswith(".yml")]
    elif os.path.exists(os.path.join(sigma, rule + ".yml")):
        names = [rule + ".yml"]
    return [os.path.join(sigma, name) for name in names]


def _front_matter(path: str) -> Dict[str, Any]:
    """The few fields of a Sigma file a page shows, read without a YAML parser.

    The pack's rules are ours and their headers are flat -- `title:`, `level:`,
    `status:`, a list of tags -- so this reads those lines and stops at the
    first line that is not one of them.  It never guesses: a field that is not
    there comes back empty, and the page draws it as empty.
    """
    out: Dict[str, Any] = {"title": "", "level": "", "status": "", "tags": [],
                           "logsource": ""}
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return out
    in_tags = False
    in_log = False
    for line in lines:
        if line.startswith("detection:"):
            break
        if line.startswith("  - ") and in_tags:
            out["tags"].append(line.strip()[2:])
            continue
        in_tags = False
        if line.startswith("logsource:"):
            in_log, in_tags = True, False
            continue
        if in_log and line.startswith("  ") and ":" in line:
            key, _, value = line.strip().partition(":")
            out["logsource"] = (out["logsource"] + " " + f"{key}={value.strip()}").strip()
            continue
        in_log = False
        for field in ("title", "level", "status"):
            if line.startswith(field + ":"):
                out[field] = line.split(":", 1)[1].strip()
                break
        if line.startswith("tags:"):
            in_tags = True
    return out


def rule_detail(rule: str) -> Dict[str, Any]:
    """One rule: what it is called, what it reads, and every query for it."""
    files = _sigma_files(rule)
    rules = []
    for path in files:
        name = os.path.splitext(os.path.basename(path))[0]
        head = _front_matter(path)
        queries = {}
        for target, ext in _coverage.TARGETS.items():
            rendered = os.path.join(_coverage.RENDERED, f"{name}.{ext}")
            if os.path.exists(rendered):
                queries[target] = rendered
        rules.append({
            "name": name,
            "file": os.path.relpath(path, ROOT),
            "title": head["title"],
            "level": head["level"],
            "status": head["status"],
            "tags": head["tags"],
            "logsource": head["logsource"],
            "queries": queries,
        })
    return {
        "rule": rule,
        "rules": rules,
        "yara": rule.startswith("UmbraC2_"),
        "found": bool(rules) or rule.startswith("UmbraC2_"),
    }


def query_text(rule: str, target: str) -> Optional[str]:
    """The rendered query for one rule and one target, or None.

    `target` is one of `eql`, `esql`, `lucene`, `splunk`.  The file extension
    is looked up in the pack's own table rather than guessed, because guessing
    was a bug there for exactly one commit.
    """
    ext = _coverage.TARGETS.get(target)
    if not ext:
        return None
    files = _sigma_files(rule)
    if not files:
        return None
    name = os.path.splitext(os.path.basename(files[0]))[0]
    path = os.path.join(_coverage.RENDERED, f"{name}.{ext}")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def for_kind(kind: str) -> Optional[Dict[str, Any]]:
    """One row, or None when the protocol does not name the kind.

    A `task submit --kind tyop` is a real mistake an operator makes, and the
    page should say "the protocol has no such kind" rather than "nothing sees
    it", because those are different sentences about different mistakes.
    """
    if kind not in _coverage.COVERED and kind not in _coverage.protocol_kinds():
        return None
    return row(kind)


# ---------------------------------------------------------------------------
# The rehearsal: what happens if I send this
# ---------------------------------------------------------------------------
#
# Everything above describes one kind in the abstract.  What an operator
# actually asks before a call is narrower: "this host, this kind -- what does
# the pack fire, and what do I get back".  The rehearsal answers that by
# joining three things that already exist and inventing none of them:
#
#   * the coverage row (what sees the kind),
#   * the rule files (what that rule is, in the deployment's own words),
#   * the catalogue (how the call is sent, and how dangerous the console
#     already considers it).
#
# It sends nothing.  The answer is what *would* be seen, which is the question
# a person has at that point and the one the console could not answer.

def rehearse(kind: str, agent: str, command: Optional[Any] = None) -> Dict[str, Any]:
    """The exposure of one call, on one host, before it is made.

    `command` is the catalogue's `task` entry when it is available, so the
    "how" is the command the page would actually run rather than a string
    invented here.  It is optional: the rehearsal is still correct without it,
    and a test can call this with a fixture.
    """
    found = for_kind(kind)
    if found is None:
        return {
            "ok": False,
            "kind": kind,
            "error": f"the protocol names no kind {kind!r}",
            "silent": None,
        }

    row_ = found
    detail = row_.get("detail") or {}
    rules = []
    for item in detail.get("rules", []):
        rules.append({
            "name": item["name"],
            "title": item["title"],
            "level": item["level"],
            "logsource": item["logsource"],
            "queries": sorted(item["queries"]),
            "file": item["file"],
        })

    # The one sentence the page leads with.  It is derived from the verdict
    # and never from the rule name, because a blind kind has no rule and the
    # sentence has to be true for it too.
    if row_["verdict"] == "covered":
        sentence = f"{kind} is seen: {len(rules)} rule(s) fire on it."
    elif row_["verdict"] == "partial":
        sentence = f"{kind} is seen in part: {len(rules)} rule(s) fire on a fragment of it."
    elif row_["verdict"] == "blind":
        sentence = f"{kind} is not seen: no rule fires, because nothing records the act."
    elif row_["verdict"] == "out-of-scope":
        sentence = f"{kind} is not an act on the host; nothing on the host records it."
    else:
        sentence = f"{kind} has no verdict; nobody has decided what sees it."

    return {
        "ok": True,
        "kind": kind,
        "agent": agent,
        "verdict": row_["verdict"],
        "sentence": sentence,
        "why": row_["why"],
        "action": row_["action"],
        "source": row_["source"],
        "rules": rules,
        "yara": bool(detail.get("yara")),
        "silent": row_["verdict"] in ("blind", "unclassified"),
        "how": _how(kind),
        "command": getattr(command, "path", "task") if command is not None else "task",
        "rpc": getattr(command, "rpc", ["task.submit"])[0] if command is not None
               and getattr(command, "rpc", None) else "task.submit",
        "danger": getattr(command, "danger", "") if command is not None else "",
        "sent": False,
        "note": "nothing was sent; this is what would be seen",
    }


# ---------------------------------------------------------------------------
# The session against the pack: what did I actually do, and who saw it
# ---------------------------------------------------------------------------
#
# The two features the console grew last were a history (what this session
# ran) and an exposure table (what the pack sees).  Kept apart they are both
# half a tool: the history says "you ran 40 calls" and the table says "42
# kinds are silent", and neither answers the question an operator or a
# detection lead actually has at the end of a session:
#
#     of what I did, how much of it would have been seen?
#
# This joins them.  Every history row that names a task kind is scored by the
# coverage table; the result is a per-session answer -- seen, seen in part,
# not seen -- plus the list of what was silent, because that list is the
# finding.  A call whose kind nobody classified is *not* counted as silent: it
# is counted as unknown, which is a different and worse problem, and the two
# must not be added together.
#
# Nothing here reads the wire.  A history row's `args` carries what the form
# sent, and `task submit` is one of the calls that puts `kind` there; rows for
# calls that are not tasks are reported as "not a task" rather than scored.

def _kind_of(row: Dict[str, Any]) -> str:
    """The task kind a history row carried, or "" when it was not a task.

    The row's own fields are tried in order of how directly they name a kind:
    an explicit `kind` in the args (what `task submit` sends) beats an RPC
    that *is* a kind (`canary.plant`).  Nothing is guessed from the command
    name -- `shell` is not a command, and pretending it was would score rows
    that never happened.
    """
    args = row.get("args")
    if isinstance(args, dict):
        kind = args.get("kind")
        if isinstance(kind, str) and kind.strip():
            return kind.strip()
    rpc = str(row.get("rpc") or "")
    if rpc in _coverage.COVERED:
        return rpc
    return ""


def score_history(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Every history row that carried a task kind, scored by the coverage table.

    Rows that are not tasks are counted and set aside: a session is mostly
    reads, and saying "12 of your 40 calls were silent" when 30 of them were
    `agents.list` would be arithmetic that sounds like a finding.
    """
    scored = []
    not_a_task = 0
    for row in rows:
        kind = _kind_of(row)
        if not kind:
            not_a_task += 1
            continue
        verdict = _coverage.COVERED.get(kind)
        status = verdict[0] if verdict else "unclassified"
        scored.append({
            "seq": row.get("seq"),
            "at": row.get("at"),
            "command": row.get("command", ""),
            "agent": (row.get("wire") or {}).get("id")
                     or (row.get("args") or {}).get("agent") or "",
            "kind": kind,
            "verdict": status,
            "rule": "" if not verdict or verdict[1] == "—" else verdict[1],
            "source": "" if not verdict or verdict[2] == "—" else verdict[2],
        })

    counts: Dict[str, int] = {}
    for item in scored:
        counts[item["verdict"]] = counts.get(item["verdict"], 0) + 1

    silent = [i for i in scored if i["verdict"] == "blind"]
    unknown = [i for i in scored if i["verdict"] == "unclassified"]
    seen = counts.get("covered", 0)
    partial = counts.get("partial", 0)

    total = len(scored)
    if not total:
        sentence = "no task has been sent from this console yet"
    else:
        sentence = (
            f"{total} task(s) sent. {seen} would have fired a rule, {partial} would have "
            f"left a fragment, and {len(silent)} left nothing to fire on."
        )
        if unknown:
            sentence += (f" {len(unknown)} carried a kind the pack never classified -- "
                         f"that is not silence, it is a gap in the table.")

    return {
        "rows": scored,
        "counts": counts,
        "total": total,
        "not_a_task": not_a_task,
        "silent": silent,
        "unknown": unknown,
        "sentence": sentence,
    }
