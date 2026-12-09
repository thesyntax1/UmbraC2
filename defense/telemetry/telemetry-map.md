# Telemetry map — where each trace of UmbraC2 is visible

A detection rule is only as good as the log it reads. This document is the
other half: for each act of the framework, **which telemetry source sees
it**, what the field looks like, and whether a host that ships the default
Windows/Linux/Android configuration records it at all.

Two rules about how this page is written:

* Nothing here is a promise about *your* estate. The "out of the box" column
  says what a default installation of the platform records; every fleet
  differs, and a gap in this table is a reason to check the gap, not to
  assume the data exists.
* Where a source is named with a number (Sysmon 10, 4624 …), the number is
  the event ID of the vendor's own documentation, not something this
  repository defines.

The row names match the rule names in `defense/yara/` and
`defense/sigma/`, so an analyst who has a hit can find its telemetry here
by name.

---

## 1. The beacon on a Windows host

| Trace | Source | Field to look at | Out of the box | Rule |
|---|---|---|---|---|
| Staged copy written | Sysmon 11 (FileCreate) | `TargetFilename` = `%LOCALAPPDATA%\Programs\<name>\<name>.exe` | Sysmon only, not enabled by default | `umbra_staged_copy.yml` |
| Staged copy's timestamp moved back | Sysmon 2 (FileCreateTime), `$STANDARD_INFORMATION` | a creation time older than the install | Sysmon with `FileCreateTime` enabled | `umbra_staged_copy.yml` (notes) |
| Run-key entry set | Sysmon 13 (RegistryEvent) | `TargetObject` ends with `\Run\<name>`, `Details` = staged path | Sysmon only | `umbra_persistence_run_key.yml` |
| Scheduled task created | Sysmon 1 (ProcessCreate) / 4698 | `schtasks.exe /Create … /TR "\"<staged>\"" /F` | yes, both | `umbra_persistence_scheduled_task.yml` |
| Service registered | 7045 (System log) | `ImagePath` = staged path, `ServiceName` controlled by the operator | yes | `umbra_persistence_run_key.yml` (notes) |
| LSASS read | Sysmon 10 (ProcessAccess) | `TargetImage` = `lsass.exe`, `GrantedAccess` ≈ `0x1010` | Sysmon only | `umbra_credential_access.yml` |
| Vault enumeration | EDR API hook, ETW `Microsoft-Windows-Credential-Manager` | `CredEnumerateW` by a non-Microsoft image | EDR only | `umbra_credential_access.yml` |
| Remote thread | Sysmon 8 (CreateRemoteThread) | `SourceImage` = staged copy, `TargetImage` = the host process | Sysmon only | `umbra_process_injection.yml` |
| Beacon process started | Sysmon 1, Security 4688 | `Image` ends `-svc.exe`, `ParentImage` = `explorer.exe` or `schtasks.exe` | 4688 on by default since Server 2016, command line needs the audit policy | `umbra_staged_copy.yml` |
| HTTP check-in | proxy / Zeek / NDR | `POST /api/v1/beacon`, body begins `UC\x01` | not on the host | `umbra_beacon_http_checkin.yml` |

**What the framework does to make this harder.** The staged copy gets an
older timestamp (`set_older_timestamp`, persist.rs), and the service name,
the value name and the task name are all operator-chosen. Only the
*pattern* survives: an executable in a user-writable directory, pointed at
by a persistence entry, started with a network connection.

---

## 2. The beacon on a Linux host

| Trace | Source | Field to look at | Out of the box | Rule |
|---|---|---|---|---|
| Systemd unit written | auditd `-w /etc/systemd`, `-w ~/.config/systemd` | a `.service` with `Description=Background service` and `ExecStart` under `~/.local/bin` | auditd only, and only with the watch | `umbra_persistence_systemd_cron.yml` |
| Crontab rewritten | auditd execve of `crontab` | `(crontab -l \| grep -v '<staged>'; echo '@reboot <staged>') \| crontab -` | auditd only | `umbra_persistence_systemd_cron.yml` |
| `ld.so.preload` written | auditd file watch | the file itself; it should not exist on a normal host | auditd only | `umbra_persistence_systemd_cron.yml` |
| `/etc/profile.d` script | auditd | a new `.sh` whose body runs one binary | auditd only | `umbra_persistence_systemd_cron.yml` |
| State directory | `~/.umbra/` | `persist.state`, `journal.state`, `evade.state`, `deadman.state` | nothing watches it | (file hunting; `defense/iocs/iocs.json`) |
| Process name | `/proc/<pid>/comm` | `umbra-beacon`, or the sanitised name | `ps`/`top` show it | (manual) |
| Tunnel interface | `ip link` | `umbra0` | nothing watches it | (manual) |
| DNS tunnel | resolver log, Zeek `dns` | numeric label + long base32 label + TXT answer | resolver only | `umbra_dns_tunnel_txt.yml` |

**What the framework does to make this harder.** The unit description is
the generic "Background service", and the file names are built from the
host name. The two things it cannot hide on a normal host are
`/etc/ld.so.preload` and `~/.umbra/`: the first is a file that should not
exist, the second is a directory that belongs to no package
(`dpkg -S` / `rpm -qf` knows nothing about it).

**The desktop of the Linux beacon.** The three senses are not an API on
Linux, so each one is a process or a device, and each leaves its own trace.

| Trace | Source | Field to look at | Out of the box | Rule |
|---|---|---|---|---|
| Screen captured | herd/execve audit, `xwd`, `import`, `gnome-screenshot`, `grim` | `CommandLine` = `xwd -root -silent -out /tmp/umbra-screen-<pid>.xwd` | auditd with an execve watch, or an EDR | `umbra_linux_desktop_capture.yml` |
| Clipboard read | execve audit, `xclip -selection clipboard -o`, `wl-paste` | `CommandLine`; the parent is the beacon, not the terminal | auditd with the execve watch | `umbra_linux_desktop_capture.yml` |
| Input device opened | `openat` audit on `/dev/input/event*` | `Path` = `/dev/input/eventN`, `Comm` = the beacon | auditd with `-w /dev/input` and `-p r` | `umbra_linux_desktop_capture.yml` |
| Keys written to a file | file_event on the path the operator chose | `TargetFilename` = `/tmp/umbra-keys-<pid>.log` | auditd file watch | `umbra_linux_desktop_capture.yml` (notes) |

The first two are cheap and loud: every capture is a process with a
recognisable command line. The third is the one worth the page, because it
is a *permission* as much as an act -- a beacon that runs as an ordinary
user cannot open `/dev/input/eventN` at all, and the rule fires on the
failed attempt only if the kernel logs it (`-p r` on the device). A
deployment that cannot afford the execve watch still gets the file_event
row, which is the one that survives the beacon closing its file.

---

## 2b. The correlations — three acts, one host

A single event is a fact; three in a row is an engagement. The two correlation
rules join the single-event rules above and are the ones worth alerting on in
a SOC with limited analyst time.

| Chain | Members | Window | What it means |
|---|---|---|---|
| `umbra_foothold_chain` | staged copy → Run key → HTTP check-in | 1 h | the foothold: a file landed, an entry points at it, and it called home |
| `umbra_credential_then_lateral` | credential access → a session to another host | 1 h | the host learned a password and used it |

Both are grouped by host, both are `temporal_ordered` — the order is the
finding, and a Run key from last month paired with a fresh download is not
the same sentence as a staged copy followed by its entry. The member rules
stay deployed as single-event rules too, at their own (lower) levels, so that
a backend without correlation support can still express the join itself.

## 2c. The same acts, on a capture instead of a log

Three of the rules above read a *log*; five read a *capture*. The distinction
is not cosmetic -- the same act produces a different kind of evidence
depending on whether the host was instrumented when it happened:

| What you hold | Tool | What it answers |
|---|---|---|
| A live or offline host | `scan.py /path` | what is on disk: the staged copy, the build strings, the phone package |
| A minidump, crashpad report, `logcat -d` | `scan.py --memory path` | what the process was *doing*: the credential read, the injection, the logcat lines, and at which address |
| A SIEM | `rendered/*.spl`, `*.lucene`, `*.eql`, `*.esql` | the same questions, as queries the product already knows how to run |

The capture rules are not evaluated by a file scan, and this is deliberate:
running them over files would report this repository's own documentation,
which quotes the same strings. `scan.py` makes the split at the rule set
(`MEMORY_ONLY`), and `tests/test_scan_memory.py` asserts the split holds in
both directions.

## 3. The console and the team server

| Trace | Source | Field | Out of the box | Rule |
|---|---|---|---|---|
| Operator RPC | server audit ledger (`umbra audit`) | chained-hash lines; `umbra audit --verify` detects an edit | inside the product | (the product's own trail) |
| Admin login | server log, `dash` | the `auth.*` events | inside the product | — |
| Certificate pinning failure | server log, console log | a fingerprint mismatch is refused before the token leaves | inside the product | — |

The server is the attacker's infrastructure in this scenario; its own audit
trail is useful to a defender only after the server is seized, and then it
is the most complete record of what the operator did. `docs/SECURITY.md`
describes the trail.

There is no *detection* rule for the server, on purpose: a rule about "a C2
server" is a rule about patterns that ordinary software shares. There is a
*reader*, though, and it is the one thing that turns a seized server into
evidence: `defense/tools/audit_ledger.py` recomputes the chain of the ledger
line by line and reports the first line whose hash does not follow from the
one before it. That is the difference between "we believe this log" and "we
can show this log was not edited" — and it is the only place in this pack
where the thing being verified is the product's own claim.

---

## 4. The Android implant

| Trace | Source | Field | Out of the box | Rule |
|---|---|---|---|---|
| Package installed | EMM / Play Protect telemetry | `PackageName` = `io.umbra.beacon`, the permission set | EMM only | `umbra_android_install.yml` |
| Accessibility service enabled | `Settings.Secure` `enabled_accessibility_services`; `dumpsys accessibility` | `io.umbra.beacon/.UmbraAccessibilityService` | `dumpsys` needs adb; EMM devices report it | `umbra_android_install.yml` |
| Device administrator | `dumpsys device_policy` | the admin receiver | `dumpsys` needs adb | `umbra_android_install.yml` |
| Foreground service | notification shade | the channel "UmbraC2 beacon" | the **user sees it** | `umbra_android_install.yml` |
| Screen capture | Android 14+ indicator; `logcat` `MediaProjectionManager` | a projection started by the implant | the indicator is on by default | `defense/yara/umbra_behavior_memory.yar` (`Screen_Capture`) |
| App logs | `adb logcat -d` | tag `umbra` | adb only | `UmbraC2_Behaviour_Android_Logcat` |
| State files | `/data/data/io.umbra.beacon/files/*.state` | `persist`, `evade`, `journal`, `deadman` | rooted / imaged device only | `defense/iocs/iocs.json` (`android.state_files`) |
| Microphone while idle | Android 12+ privacy indicator | the mic dot | **the user sees it** | — |

**The honest part.** An Android implant that holds the permissions this one
holds is *visible to its user*: the accessibility service is listed in
Settings, the device administrator is listed in Security, the foreground
service shows a notification, and Android 12 and later draw a dot when the
microphone or the camera is in use. A user who knows what these screens
mean can find it without any of the tooling above. That is not a weakness
of the detection; it is the shape of the platform, and it is why the
response list for a phone starts with the Settings app and not with logcat.

---

## 5. The gaps — what this map does not cover

| Gap | Why | What closes it |
|---|---|---|
| A rebuild with every string rotated | the YARA pack is string-based; the Sigma rules are behavioural | the Sigma rules; a memory capture of a live beacon |
| A transport that looks like ordinary traffic (S3, SMTP) | the check-in is a normal request to a normal service | the `umbra/v1/mail/secret` label (`iocs.json`), the timing regularity of the beacon |
| A beacon that never persists | the persistence rules are most of the file-level coverage | process lineage and network, not artefacts |
| An operator who names every artefact by hand | the default names are what many rules key on | the behavioural rules, and the state directory that the implant writes regardless |
| The server, the operator console | out of scope by design | the product's own audit trail after seizure |

Each gap has an owner in the plan: `docs/KNOWN-LIMITATIONS.md` in the
product, and `defense/README.md` section "What this pack does not do" in
this pack.
