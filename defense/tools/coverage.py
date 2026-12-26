#!/usr/bin/env python3
"""Every task kind in the protocol, against the detection content that covers it.

The question a detection lead asks is not "how many rules do you have" but
"which tasks can you see, and which can you not".  Neither this repository
nor its pack could answer that, because the two lists lived apart: the task
kinds in `docs/PROTOCOL.md` (the contract) and the rules in `defense/`.
This tool puts them in one table, states the answer for each kind, and
refuses to let the answer be vague.

How a kind is classified
------------------------
Each kind gets exactly one verdict, and the verdict is derived, not chosen:

  covered          a rule in `defense/sigma/` names the behaviour, and the
                   `COVERED` entry says which one and on which telemetry
                   source.  The mapping is a table in this file, next to the
                   reason, so that a reviewer can argue with it.
  partial          the act leaves a trace, but only a fragment of it: a
                   credential read that no rule distinguishes from a backup
                   agent, a phone task whose evidence lives on the handset.
  blind            the act leaves nothing a stock host records: it happens
                   inside the process (`sysinfo`, `ps`, `ls`) or the trace is
                   on a device the rule set does not read.
  out-of-scope     the kind is not an act on a target: `sleep`, `ping`,
                   `exit`, `update` configure the session.

The verdicts are hand-written because detection coverage *is* a judgement;
what is generated is everything else -- the list of kinds, which ones are
missing from the table, and the counts.  `--check` fails when the protocol
gained a kind that the table has never seen, which is the failure mode that
matters: a new task ships and the coverage document quietly says it is
covered by yesterday's number.

    python3 defense/tools/coverage.py            # print the table
    python3 defense/tools/coverage.py --write    # regenerate docs/COVERAGE.md
    python3 defense/tools/coverage.py --check    # fail on a kind with no verdict
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROTOCOL = os.path.join(ROOT, "docs", "PROTOCOL.md")
OUT = os.path.join(ROOT, "defense", "COVERAGE.md")
RENDERED = os.path.join(ROOT, "defense", "rendered")
SIGMA = os.path.join(ROOT, "defense", "sigma")
# target -> the extension render.py writes (a target is not an extension:
# the splunk target produces .spl, and guessing was a bug here for exactly
# one commit).
TARGETS = {"eql": "eql", "esql": "esql", "lucene": "lucene", "splunk": "spl"}

# kind -> (verdict, rule or rule family, telemetry source, the sentence)
#
# The rule names are the files under defense/sigma/ (without .yml) or the
# phrase "memory rule" for the YARA set, which needs a capture.  The source
# is the log the rule reads, which is the part a deployment has to have on.
COVERED: dict[str, tuple[str, str, str, str]] = {
    # ---- execution and collection: the shell leaves a process ------------
    "shell": ("covered", "umbra_staged_copy", "Sysmon 1", "the shell the implant runs is a child of the staged copy"),
    "script": ("covered", "umbra_staged_copy", "Sysmon 1", "an interpreter started by the staged copy"),
    "bof": ("partial", "umbra_process_injection", "Sysmon 8", "the COFF object runs in memory; only the thread it creates is visible"),
    "ext": ("partial", "umbra_process_injection", "Sysmon 8", "a module mapped into the beacon; the load itself leaves no file"),
    "wasm": ("blind", "—", "—", "an interpreter inside the beacon: no syscall, no file, no log"),
    "shellcode": ("partial", "umbra_process_injection", "Sysmon 8", "the allocation and the thread are visible (on Unix: the PROT_EXEC anonymous mapping in /proc/self/maps); the bytes are not"),
    "inject": ("covered", "umbra_process_injection", "Sysmon 8", "allocate, write, create a remote thread"),

    # ---- reconnaissance --------------------------------------------------
    "sysinfo": ("blind", "—", "—", "reads what the process can already see"),
    "ls": ("blind", "—", "—", "a directory read; no audit policy records it by default"),
    "cat": ("blind", "—", "—", "a file read; see the note on auditd below"),
    "download": ("partial", "umbra_beacon_http_checkin", "proxy / Zeek", "the file leaves over the check-in; the read on the host is invisible"),
    "upload": ("partial", "umbra_beacon_http_checkin", "proxy / Zeek", "the file arrives over the same channel"),
    "find": ("blind", "—", "—", "a walk of the filesystem"),
    "ps": ("blind", "—", "—", "a process list"),
    "env": ("blind", "—", "—", "an environment read"),
    "pwd": ("blind", "—", "—", "one path"),
    "hash": ("blind", "—", "—", "a read of a file that was already there"),
    "triage": ("blind", "—", "—", "hashes and entropy of a file"),
    "tail": ("blind", "—", "—", "a read of the end of a file"),
    "touch": ("covered", "umbra_staged_copy", "Sysmon 11", "moves a timestamp; Sysmon 2 sees the change"),
    "netinfo": ("blind", "—", "—", "the interface table"),
    "scan": ("partial", "umbra_lateral_session", "Zeek conn", "a port scan is many connections; the rule sees the ports it names"),
    "resolve": ("partial", "umbra_dns_tunnel_txt", "resolver", "a name lookup; the tunnel rule only sees the tunnel's shape"),
    "recon": ("partial", "umbra_credential_access", "EDR API hook", "the credential and share parts are visible; the rest is reads"),
    "recon.suggest": ("out-of-scope", "—", "—", "the server ranks findings; nothing happens on the host"),
    "domain.map": ("out-of-scope", "—", "—", "the server reads the graph it already has"),

    # ---- credentials and privilege ---------------------------------------
    "creds": ("covered", "umbra_credential_access", "Sysmon 10", "lsass read and vault enumeration"),
    "token": ("partial", "umbra_credential_access", "Sysmon 10", "the token operations follow a credential read"),
    "privesc": ("partial", "umbra_credential_access", "Sysmon 10", "the privileges touched are logged by 4672/4673"),
    "proc.memory": ("partial", "UmbraC2_Behaviour_Credential_Access", "memory capture", "a dump of another process is a read of its memory"),

    # ---- lateral ----------------------------------------------------------
    "wmi.exec": ("covered", "umbra_lateral_session", "Zeek conn (135)", "DCOM/RPC to another host"),
    "dcom.exec": ("covered", "umbra_lateral_session", "Zeek conn (135)", "DCOM activation"),
    "smb.exec": ("covered", "umbra_lateral_session", "Zeek conn (445)", "SMB service control"),
    "winrm.exec": ("covered", "umbra_lateral_session", "Zeek conn (5985)", "WinRM session"),
    "ssh.exec": ("covered", "umbra_lateral_session", "Zeek conn (22)", "SSH session"),
    "ldap.query": ("partial", "umbra_lateral_session", "Zeek conn (389)", "a read of the directory: 389 is in no rule of the pack"),
    "vpn": ("covered", "UmbraC2_Peer_And_Tunnel_Strings", "memory rule", "the umbra0 interface and the vpn labels"),
    "tunnel": ("covered", "UmbraC2_Peer_And_Tunnel_Strings", "memory rule", "the tunnel labels in a capture"),
    "p2p": ("covered", "UmbraC2_Peer_And_Tunnel_Strings", "memory rule",
            "the p2p hello and ack labels, over TCP and over a Windows named pipe (no port to see in the pipe case)"),
    # The note covers the pipe form of the link too, because it is the same
    # kind with a different `action`: a pipe pivot opens no port, so Zeek has
    # nothing to see and a network rule cannot fire.  What is on disk is the
    # pipe path, and what is in a capture is the same peer hello as a TCP
    # pivot.  The rule that fires is still the memory rule, and the operator
    # reading this table is told which half of the link it covers.

    # ---- persistence and evasion -----------------------------------------
    "persist": ("covered", "umbra_persistence_*", "Sysmon 11/13, auditd", "the entry and the staged copy"),
    "unpersist": ("covered", "umbra_persistence_*", "Sysmon 12/14", "the removal is a delete of the same key or file"),
    "persist.list": ("out-of-scope", "—", "—", "reads the state file; the reads are already covered by persist"),
    "persist.verify": ("out-of-scope", "—", "—", "same"),
    "persist.migrate": ("covered", "umbra_persistence_*", "Sysmon 11/13", "a second entry appears, the first is removed"),
    "persist.health": ("out-of-scope", "—", "—", "same"),
    "evade.report": ("blind", "—", "—", "the beacon describes itself; it does not act"),
    "evade.posture": ("blind", "—", "—", "a read of its own posture"),
    "evade.profile": ("partial", "umbra_staged_copy", "Sysmon 1", "the profile changes cadence, not artefacts"),
    "evade.shape": ("partial", "umbra_beacon_http_checkin", "proxy", "the shape of the traffic changes; the rule keys on the body"),
    "evade.killswitch": ("covered", "umbra_persistence_*", "Sysmon 11/13", "the switch is a file or a key it writes and later checks"),
    "hygiene.memory": ("blind", "—", "—", "wipes its own memory; the act is the absence of evidence"),
    "hygiene.process": ("blind", "—", "—", "same"),
    "sleep": ("out-of-scope", "—", "—", "a session parameter"),

    # ---- desktop senses ---------------------------------------------------
    "screenshot": ("partial", "UmbraC2_Behaviour_Screen_Capture", "memory capture", "the capture is a GDI call in the beacon; no log"),
    "screen.stream": ("partial", "UmbraC2_Behaviour_Screen_Capture", "memory capture", "same"),
    "window.list": ("blind", "—", "—", "an enumeration of the window table"),
    # The Linux desktop is a stack of processes, not an API, and a process is
    # what a rule can read: a capture is `xwd -root`, a clipboard read is
    # `xclip -selection clipboard -o`, and the key logger opens
    # /dev/input/eventN.  That is why these three moved from blind to partial
    # when the Linux beacon stopped refusing them -- the act became visible at
    # the same time it became possible.  On Windows and macOS the same acts are
    # in-process calls and the verdict there is still blind, which the reason
    # column has to say.
    "keylog": ("partial", "umbra_linux_desktop_capture", "openat on /dev/input, execve of the capture tools",
               "the Linux mode is a device open and is visible; the Windows/macOS hook is not"),
    "keylog.file": ("partial", "umbra_linux_desktop_capture", "auditd file_event on the log",
                    "the Linux log is a file whose path the operator chooses, and the rule names the pattern"),
    "clipboard": ("partial", "umbra_linux_desktop_capture", "execve of xclip / xsel / wl-paste",
                  "the Linux clipboard needs a process; the Win32 read does not leave one"),
    "clipboard.watch": ("blind", "—", "—", "same, in a loop"),
    "clipboard.sniff": ("blind", "—", "—", "same"),
    "wifi.profiles": ("partial", "umbra_lateral_session", "Sysmon 1", "netsh/wlancfg reads are noisy only if 4688 has command lines"),
    "browser.creds": ("partial", "umbra_credential_access", "EDR", "a read of the browser's secret store; DPAPI is in the credential rule"),
    "browser.cookies": ("partial", "umbra_credential_access", "EDR", "a read of the browser's cookie store; a session cookie is a credential that rides along"),
    "av.survey": ("blind", "—", "—", "a read of the security products"),
    "usb.history": ("blind", "—", "—", "a registry read"),
    "registry": ("blind", "—", "—", "the read; the writes are covered by the persistence rules"),
    "host.guide": ("out-of-scope", "—", "—", "the server renders advice"),

    # ---- phone ------------------------------------------------------------
    "ui.screen": ("blind", "—", "—", "an accessibility read of the screen"),
    "ui.tap": ("blind", "—", "—", "a synthetic touch"),
    "ui.text": ("blind", "—", "—", "a text entry"),
    "ui.scroll": ("blind", "—", "—", "a scroll"),
    "ui.global": ("blind", "—", "—", "a global action"),
    "ui.events": ("blind", "—", "—", "an event stream"),
    "ui.stream": ("partial", "UmbraC2_Behaviour_Screen_Capture", "on-device", "the projection is visible to the user, not to a rule"),
    "gps.locate": ("blind", "—", "—", "a location read"),
    "wifi.dump": ("blind", "—", "—", "a scan of the access points"),
    "bluetooth.scan": ("blind", "—", "—", "a scan of the devices"),
    "contacts.dump": ("blind", "—", "—", "a contacts read"),
    "sms.dump": ("blind", "—", "—", "an SMS read"),
    "sms.watch": ("blind", "—", "—", "a receiver on new SMS"),
    "notifications.watch": ("blind", "—", "—", "a listener on new notifications"),
    "call.logs": ("blind", "—", "—", "a call log read"),
    "media.mic": ("partial", "UmbraC2_Behaviour_Screen_Capture", "on-device", "the microphone indicator is shown by the platform"),
    "media.camera": ("partial", "UmbraC2_Behaviour_Screen_Capture", "on-device", "same, for the camera"),
    "live.screen": ("partial", "UmbraC2_Behaviour_Screen_Capture", "on-device", "same, for the projection"),
    "phish.overlay": ("covered", "umbra_android_install", "EMM", "the overlay permission is in the install rule"),
    "app.dump": ("blind", "—", "—", "a read of an application's files"),
    "emulator.detect": ("blind", "—", "—", "a set of file probes"),
    "anti.forensic": ("partial", "umbra_persistence_*", "Sysmon 12/14", "the deletion of its own artefacts is a delete"),
    "evade.suicide": ("covered", "umbra_android_install", "EMM", "the package is removed; the install rule's alert closes"),
    "session.open": ("covered", "umbra_lateral_session", "Zeek conn", "the session is a connection to another host"),
    "session.input": ("out-of-scope", "—", "—", "keystrokes into a session already covered"),
    "session.close": ("out-of-scope", "—", "—", "the end of a covered session"),
    "proc.kill": ("covered", "umbra_staged_copy", "Sysmon 1", "the kill is a process the staged copy starts"),

    # ---- hygiene of the engagement itself --------------------------------
    "wipe.survey": ("out-of-scope", "—", "—", "a read of what it would remove"),
    "wipe.run": ("partial", "umbra_persistence_*", "Sysmon 12/14", "the deletions are visible; the file itself is gone"),
    "wipe.verify": ("out-of-scope", "—", "—", "a read that the wipe worked"),
    "wipe.self": ("partial", "UmbraC2_Behaviour_Persistence_Writers", "memory capture", "the binary deletes itself; the image stays in memory"),
    "wipe.deadman": ("out-of-scope", "—", "—", "a timer"),
    "wipe.all": ("partial", "umbra_persistence_*", "Sysmon 12/14", "every artefact and then the implant itself are removed; what is gone leaves no log"),
    "wipe.deadman.status": ("out-of-scope", "—", "—", "a read of the switch file; nothing changes"),
    "wipe.deadman.trigger": ("covered", "umbra_persistence_*", "Sysmon 11/13", "the switch is fired by writing its deadline file"),
    "forensics.report": ("out-of-scope", "—", "—", "the server writes a report"),
    "forensics.timeline": ("out-of-scope", "—", "—", "same"),
    "decommission": ("covered", "umbra_persistence_*", "Sysmon 12/14", "every entry the engagement made is removed"),
    "hunt.scan": ("out-of-scope", "—", "—", "the hunt only reads; its own IO is not an act"),
    "canary.plant": ("covered", "umbra_staged_copy", "Sysmon 11", "a file appears in a directory it does not belong in"),
    "canary.check": ("blind", "—", "—", "a stat of a file"),
    "baseline.look": ("blind", "—", "—", "a stat of a file"),
    "update": ("out-of-scope", "—", "—", "a session parameter"),
    "ping": ("out-of-scope", "—", "—", "a keepalive"),
    "exit": ("out-of-scope", "—", "—", "the end of a session"),
}


def protocol_kinds() -> list[str]:
    """The task kinds, read out of the contract rather than copied here."""
    with open(PROTOCOL, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("| kind | args | result |"))
    kinds = []
    for line in lines[start + 2:]:
        if not line.startswith("|"):
            break
        m = re.match(r"\|\s*`([^`]+)`", line)
        if m and m.group(1) not in kinds:
            kinds.append(m.group(1))
    return kinds


def counts(verdicts: list[str]) -> dict:
    out: dict[str, int] = {}
    for v in verdicts:
        out[v] = out.get(v, 0) + 1
    return out


def deployable(rule: str) -> str:
    """How a rule named by a verdict can be run: sigma targets, YARA, both, or none.

    A coverage verdict is a claim about a log; a rendered query or a rule that
    compiles is the claim that somebody can *act* on it.  The two are not the
    same, and this column is where they are allowed to disagree: `—` means the
    pack sees the act only if the deployment writes its own query.
    """
    names = [rule]
    if rule.endswith("*"):
        stem = rule.rstrip("*")
        names = [os.path.splitext(f)[0] for f in sorted(os.listdir(SIGMA))
                 if f.startswith(stem) and f.endswith(".yml")]
    if rule == "—":
        return "—"
    sigma = [n for n in names if os.path.exists(os.path.join(SIGMA, n + ".yml"))]
    yara = [n for n in names if n.startswith("UmbraC2_")]
    parts = []
    if sigma:
        have = [target for n in sigma for target, ext in TARGETS.items()
                if os.path.exists(os.path.join(RENDERED, f"{n}.{ext}"))]
        missing = [n for n in sigma
                   if not any(os.path.exists(os.path.join(RENDERED, f"{n}.{ext}"))
                              for ext in TARGETS.values())]
        if have:
            parts.append("sigma: " + ", ".join(sorted(set(have))))
        if missing:
            parts.append(f"{len(missing)} sigma rule(s) render nowhere")
    if yara:
        parts.append("YARA (files or a capture)")
    if not parts:
        return "**no rule file**"
    return "; ".join(parts)


def render() -> str:
    kinds = protocol_kinds()
    rows = []
    verdicts = []
    for kind in kinds:
        entry = COVERED.get(kind)
        if entry is None:
            rows.append((kind, "MISSING", "—", "—", "no verdict in defense/tools/coverage.py"))
            verdicts.append("MISSING")
            continue
        verdict, rule, source, why = entry
        rows.append((kind, verdict, rule, source, why))
        verdicts.append(verdict)
    c = counts(verdicts)
    total = len(kinds)
    pct = lambda n: f"{100.0 * n / total:.0f}%" if total else "0%"

    out = []
    out.append("# Detection coverage, task by task")
    out.append("")
    out.append("Every task kind in [`docs/PROTOCOL.md`](../docs/PROTOCOL.md), against")
    out.append("the rules in this pack. The kinds are read out of the contract and this")
    out.append("file is generated by `defense/tools/coverage.py --write`; the verdicts are")
    out.append("a judgement written down in that tool, one line of reason each, so that")
    out.append("the number below can be argued with instead of trusted.")
    out.append("")
    out.append("| verdict | kinds | share | what it means |")
    out.append("|---|---|---|---|")
    out.append(f"| covered | {c.get('covered',0)} | {pct(c.get('covered',0))} | a rule names the act and the source it reads is in the table |")
    out.append(f"| partial | {c.get('partial',0)} | {pct(c.get('partial',0))} | something of the act survives, not enough for an alert alone |")
    out.append(f"| blind | {c.get('blind',0)} | {pct(c.get('blind',0))} | nothing a stock host records, or nothing this pack reads |")
    out.append(f"| out-of-scope | {c.get('out-of-scope', 0)} | "
               f"{pct(c.get('out-of-scope', 0))} | not an act on a target |")
    out.append(f"| **total** | **{total}** | 100% | |")
    out.append("")
    out.append("The honest reading of the table: the pack covers the acts that touch the")
    out.append("host's own boundaries -- persistence, credentials, injection, the way in and")
    out.append("the way out -- and is blind to everything that happens inside the beacon's")
    out.append("own process. That is not an accident of this pack; it is where an")
    out.append("in-memory framework lives. A rule for `sysinfo` would be a rule about")
    out.append("reading files, and it would fire on every process on every host.")
    out.append("")
    out.append("## The table")
    out.append("")
    out.append("| task kind | verdict | rule | the log that sees it | runs on | why |")
    out.append("|---|---|---|---|---|---|")
    for kind, verdict, rule, source, why in rows:
        mark = {"covered": "**covered**", "partial": "partial", "blind": "blind",
                "out-of-scope": "out of scope", "MISSING": "**MISSING**"}.get(verdict, verdict)
        out.append(f"| `{kind}` | {mark} | {rule} | {source} | "
                   f"{deployable(rule) if verdict in ('covered', 'partial') else '—'} "
                   f"| {why} |")
    out.append("")
    out.append("## What the blind rows mean for a deployment")
    out.append("")
    out.append("A `blind` row is not a defect in the pack; it is a statement that the")
    out.append("act is invisible to the telemetry in the `logsource` of these rules. Three")
    out.append("ways to turn some of them into `partial` or `covered`, in the order they")
    out.append("are worth doing:")
    out.append("")
    out.append("1. **Command-line auditing on 4688 / Sysmon 1.** `script`, `shell`, `ps`,")
    out.append("   `wifi.profiles` and `browser.creds` all become visible when the")
    out.append("   command line is logged, because the beacon runs the platform's own")
    out.append("   tools for them.")
    out.append("2. **auditd rules on the files the tasks read.** `cat`, `download` and")
    out.append("   `find` become `partial` when the directories that matter (browser")
    out.append("   profiles, the SSH directory, the document roots of the host) are")
    out.append("   watched. The pack does not ship such a ruleset because the right")
    out.append("   directories are the estate's, not the tool's.")
    out.append("3. **An EDR that hooks the API.** `screenshot`, `keylog`, `clipboard`,")
    out.append("   `proc.memory` and `bof` are all one or two API calls; an EDR that")
    out.append("   hooks them sees all of them and the YARA memory rules confirm.")
    out.append("")
    out.append("The phone rows stay blind in a different way: the evidence there is on")
    out.append("the handset and in the EMM, and `umbra_android_install.yml` is the one")
    out.append("rule that reads it. `defense/telemetry/telemetry-map.md` section 4 says")
    out.append("why -- the device itself shows the user an accessibility service, a")
    out.append("device administrator and a foreground notification.")
    out.append("")
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true", help="write defense/COVERAGE.md")
    ap.add_argument("--check", action="store_true",
                    help="exit 1 when a task kind has no verdict, or the file is stale")
    args = ap.parse_args()

    kinds = protocol_kinds()
    missing = [k for k in kinds if k not in COVERED]
    extra = [k for k in COVERED if k not in kinds]
    text = render()

    if args.write:
        with open(OUT, "w", encoding="utf-8") as handle:
            handle.write(text)
        print(f"wrote {os.path.relpath(OUT, ROOT)} ({len(kinds)} kinds)")

    if missing:
        print(f"FAIL  {len(missing)} task kind(s) have no verdict: {', '.join(missing)}")
        return 1
    if extra:
        print(f"WARN  {len(extra)} verdict(s) name a kind the protocol does not have: "
              f"{', '.join(extra)}")
    if args.check:
        if not os.path.exists(OUT):
            print(f"FAIL  {os.path.relpath(OUT, ROOT)} does not exist (run --write)")
            return 1
        if open(OUT, encoding="utf-8").read() != text:
            print(f"FAIL  {os.path.relpath(OUT, ROOT)} is stale (run --write)")
            return 1
        print(f"ok    {len(kinds)} kinds, every one has a verdict, the table is current")
        return 0
    if not args.write:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
