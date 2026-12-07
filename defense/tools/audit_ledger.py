#!/usr/bin/env python3
"""Read a seized team-server audit ledger: what the operator did, in order.

The framework's own trail is the most complete record of an engagement that
exists anywhere -- and it only becomes evidence after the server is in the
defender's hands.  At that point the question is not "did it run" but "what
did it do, to whom, and in what order", and the answer is in one file of
JSON lines whose links form a hash chain.

This tool:

  verify    recompute the chain, line by line, and report the first line whose
            hash does not follow from the one before it.  An edited, removed
            or inserted line breaks every link after it; the first break is
            the first line that lies.
  summary   what the ledger says: the operators, the commands, the agents, the
            time span, the commands that failed.
  timeline  one line per entry, in order, with the time and who did it.
  iocs      the strings a defender wants out of a ledger -- agent ids, hosts
            and task kinds -- in a shape that can go back into `hunt.scan`.

The chain is the framework's, not this tool's: `audit.ChainHash` hashes
`prev + "|" + json(entry without its hash)`, so the recomputation below is a
restatement of what `server/internal/audit/audit.go` does.  When the two
disagree the ledger is the one that is wrong (or the code changed and the
ledger predates it), and the tool says which line and why.

Usage
-----
    python3 defense/tools/audit_ledger.py verify  audit.log
    python3 defense/tools/audit_ledger.py summary audit.log
    python3 defense/tools/audit_ledger.py timeline audit.log --since 2026-01-01
    python3 defense/tools/audit_ledger.py iocs audit.log --json out.json

The ledger may be rotated (`audit.log.1`, `audit.log.2`, ...).  `--rotations`
tells the tool how many generations to walk, oldest first, exactly as
`ledgerFiles()` does on the server: the chain continues through a rotation.

Exit codes: 0 clean, 1 the chain is broken (or the file cannot be read),
2 the arguments are wrong.  `verify` is the one to put in a pipeline.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter

# The shape of an entry, from server/internal/audit/audit.go (type Entry).
FIELDS = ("at", "operator", "peer", "transport", "cmd", "ok", "err",
          "agent_id", "task_id", "detail", "ms", "hash")


def chain_hash(head: str, entry: dict) -> str:
    """The next link: sha256(head + "|" + json(entry without its hash)).

    The Go side marshals the struct, which writes every field in a fixed
    order and omits the empty ones (`omitempty`).  The restatement here has
    to reproduce that exactly or every line looks broken -- so it rebuilds
    the object in the struct's field order, drops the fields Go would drop,
    and separates with the same bytes (`json.Marshal` writes no spaces).
    """
    body = {}
    for field in FIELDS:
        if field == "hash":
            continue
        if field not in entry:
            continue
        value = entry[field]
        # Go's omitempty: absent for "", false, 0, empty slice/map.
        if field in ("err", "detail", "peer", "transport", "agent_id", "task_id"):
            if value in ("", None):
                continue
        if field == "ms" and value == 0:
            continue
        if field == "ok" and value is False:
            # `ok` is NOT omitempty in the Go struct (no tag suffix), so it
            # is written even when false.  Kept explicit for that reason.
            pass
        body[field] = value
    raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False, sort_keys=False)
    # json.dumps escapes </> the same way Go does not; the values in a
    # ledger are command names and ids, and a mismatch is reported rather
    # than hidden, so this is left as is on purpose.
    digest = hashlib.sha256((head + "|").encode() + raw.encode()).hexdigest()
    return digest


def ledger_files(path: str, rotations: int) -> list[str]:
    """Oldest first, then the current file: the order the chain runs in."""
    out = []
    for i in range(rotations, 0, -1):
        name = f"{path}.{i}"
        if os.path.exists(name):
            out.append(name)
    out.append(path)
    return out


def read_entries(paths: list[str]):
    """Every entry, in chain order, with the file and line it came from."""
    out = []
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                for number, line in enumerate(handle, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError as exc:
                        yield (path, number, None, f"not JSON: {exc}")
                        continue
                    if not isinstance(entry, dict) or "hash" not in entry:
                        yield (path, number, None, "no hash: not a ledger line")
                        continue
                    yield (path, number, entry, None)
        except OSError as exc:
            yield (path, 0, None, f"cannot read: {exc}")


def verify(paths: list[str], quiet: bool = False) -> int:
    head = ""
    count = 0
    for path, number, entry, problem in read_entries(paths):
        if problem:
            print(f"BROKEN {path}:{number}: {problem}")
            return 1
        count += 1
        want = chain_hash(head, entry)
        if want != entry["hash"]:
            print(f"BROKEN {path}:{number}: the link does not follow")
            print(f"       entry says  {entry['hash']}")
            print(f"       recomputed  {want}")
            print(f"       at          {entry.get('at', '?')}  {entry.get('operator', '?')}  "
                  f"{entry.get('cmd', '?')}")
            print()
            print("An edited, inserted or removed line breaks every link after it:")
            print("the first break is the first line that lies.  Compare it with the")
            print("signed anchor (`audit.WriteAnchor`) if the deployment kept one -- the")
            print("anchor is the head the operator wrote down, and it cannot be")
            print("recomputed from a ledger that was rewritten.")
            return 1
        head = entry["hash"]
    if not quiet:
        print(f"ok    {count} entries, chain intact")
        print(f"      head {head or '(empty ledger)'}")
    return 0


def summary(paths: list[str]) -> int:
    entries = []
    for path, number, entry, problem in read_entries(paths):
        if problem:
            print(f"skipped {path}:{number}: {problem}", file=sys.stderr)
            continue
        entries.append(entry)
    if not entries:
        print("the ledger holds no entry")
        return 0
    first, last = entries[0], entries[-1]
    print(f"entries    {len(entries)}")
    print(f"span       {first.get('at')}  ..  {last.get('at')}")
    print(f"operators  {', '.join(sorted({e.get('operator','?') for e in entries}))}")
    print(f"agents     {len({e.get('agent_id') for e in entries if e.get('agent_id')})}")
    print(f"failed     {sum(1 for e in entries if not e.get('ok'))}")
    print()
    print("commands:")
    for cmd, count in Counter(e.get("cmd", "?") for e in entries).most_common():
        print(f"  {count:>5}  {cmd}")
    agents = Counter(e.get("agent_id") for e in entries if e.get("agent_id"))
    if agents:
        print("\nagents touched:")
        for agent, count in agents.most_common(20):
            print(f"  {count:>5}  {agent}")
    failures = [e for e in entries if not e.get("ok")]
    if failures:
        print("\nthe commands that failed (the first ten):")
        for e in failures[:10]:
            print(f"  {e.get('at')}  {e.get('operator')}  {e.get('cmd')}  "
                  f"{str(e.get('err',''))[:90]}")
    return 0


def timeline(paths: list[str], since: str | None, until: str | None, limit: int | None) -> int:
    shown = 0
    for path, number, entry, problem in read_entries(paths):
        if problem:
            continue
        at = str(entry.get("at", ""))
        if since and at < since:
            continue
        if until and at > until:
            continue
        mark = "ok  " if entry.get("ok") else "FAIL"
        agent = entry.get("agent_id") or "-"
        print(f"{at}  {entry.get('operator','?'):<12} {mark}  "
              f"{entry.get('cmd','?'):<24} {agent:<20} {str(entry.get('detail',''))[:60]}")
        shown += 1
        if limit and shown >= limit:
            print(f"... stopped at --limit {limit}")
            break
    if shown == 0:
        print("no entry in that window")
    return 0


def iocs(paths: list[str], as_json: str | None) -> int:
    """The ledger's own indicators, in the shape `hunt.scan` takes.

    A task id is not an indicator; an agent id, a host name (when the ledger
    recorded one) and a task *kind* are.  The kinds are what a defender can
    sweep a fleet for -- "did any host run `persist` or `creds` in the last
    week" is a question a ledger answers about the past and a hunt answers
    about the present.
    """
    agents, kinds, hosts = set(), set(), set()
    for path, number, entry, problem in read_entries(paths):
        if problem:
            continue
        if entry.get("agent_id"):
            agents.add(entry["agent_id"])
        if entry.get("cmd"):
            kinds.add(entry["cmd"])
        detail = str(entry.get("detail", ""))
        for token in detail.replace(",", " ").split():
            if token.count(".") >= 2 and all(c.isalnum() or c in ".-_" for c in token):
                hosts.add(token)
    print(f"agents  {len(agents)}")
    for a in sorted(agents):
        print(f"  {a}")
    print(f"\ncommands  {len(kinds)}")
    for k in sorted(kinds):
        print(f"  {k}")
    if hosts:
        print(f"\nhost-like strings in the details  {len(hosts)}")
        for h in sorted(hosts)[:40]:
            print(f"  {h}")
    if as_json:
        report = {
            "tool": "defense/tools/audit_ledger.py",
            "agents": sorted(agents),
            "commands": sorted(kinds),
            "hosts": sorted(hosts),
        }
        with open(as_json, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
            handle.write("\n")
        print(f"\nwritten to {as_json} (the shape `hunt.scan` takes, per agent)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["verify", "summary", "timeline", "iocs"])
    ap.add_argument("ledger", help="the audit.log of the server (or its oldest rotation)")
    ap.add_argument("--rotations", type=int, default=0,
                    help="how many audit.log.N generations to walk, oldest first")
    ap.add_argument("--since", help="timeline: only entries at or after this timestamp")
    ap.add_argument("--until", help="timeline: only entries at or before this timestamp")
    ap.add_argument("--limit", type=int, help="timeline: stop after this many lines")
    ap.add_argument("--json", metavar="FILE", help="iocs: also write the report as JSON")
    args = ap.parse_args()

    if not os.path.exists(args.ledger):
        print(f"audit_ledger: {args.ledger} does not exist", file=sys.stderr)
        return 2
    paths = ledger_files(args.ledger, args.rotations)
    if args.command == "verify":
        return verify(paths)
    if args.command == "summary":
        return summary(paths)
    if args.command == "timeline":
        return timeline(paths, args.since, args.until, args.limit)
    return iocs(paths, args.json)


if __name__ == "__main__":
    sys.exit(main())
