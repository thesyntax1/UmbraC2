# Defence pack

Detection content for UmbraC2, written against **the code in this
repository** rather than against a captured sample.

The framework in the parent directory is a red-team product. This directory
is the other side of it: the rules, indicators and telemetry a defender needs
to find it on a host, in a network, or on a phone — and the reasoning behind
each one, so that a rule can be argued with instead of trusted.

```
defense/
├── yara/                     detection rules over files and memory captures
│   ├── umbra_protocol.yar            wire constants, HKDF labels: every build
│   ├── umbra_implant.yar             state dir, staged copies, stagers
│   ├── umbra_build_fingerprints.yar  ELF / PE / Go / Android build metadata
│   ├── umbra_android.yar             manifest, DEX, permission set
│   └── umbra_behavior_memory.yar     memory captures: creds, injection, logcat
├── sigma/                    detection rules over logs
│   ├── umbra_staged_copy.yml              Sysmon 11
│   ├── umbra_persistence_run_key.yml      Sysmon 13
│   ├── umbra_persistence_scheduled_task.yml  schtasks
│   ├── umbra_persistence_systemd_cron.yml Linux + macOS file events
│   ├── umbra_credential_access.yml        lsass read, vault enumeration
│   ├── umbra_process_injection.yml        remote thread
│   ├── umbra_beacon_http_checkin.yml      proxy / Zeek / NDR
│   ├── umbra_dns_tunnel_txt.yml           resolver logs
│   ├── umbra_android_install.yml          EMM / package install
│   ├── umbra_lateral_session.yml          member rule of a correlation
│   └── correlation/
│       ├── umbra_foothold_chain.yml       staged copy → Run key → check-in
│       └── umbra_credential_then_lateral.yml  creds → a session out
├── iocs/iocs.json            every indicator, with the source line it came from
├── telemetry/telemetry-map.md  which log sees which act, and the gaps
├── COVERAGE.md               every task kind in the protocol, against this pack
├── RENDERING.md              every rule, translated per target, and what is left open
├── MAPPING.md                which fields your deployment already has, and which not
├── pipelines/                our field mappings for the products pySigma does not cover
├── rendered/                 the queries themselves: .spl .lucene .eql .esql
└── tools/
    ├── verify_pack.py        compiles the rules, checks the positives/negatives
    ├── check_constants.py    the pack against the code: no drift
    ├── coverage.py           generates COVERAGE.md, fails on a kind with no verdict
    ├── render.py             generates rendered/ + RENDERING.md through pySigma
    ├── mapping.py            generates MAPPING.md: field-by-field, from the pipelines
    ├── scan.py               scans a tree, or a memory capture, with the rules
    └── audit_ledger.py       reads a seized team-server ledger, verifies the chain
```

`scan.py` and `audit_ledger.py` are the two tools a defender runs rather than
reads. The first one walks a host -- or opens a memory capture -- and prints
each hit with the strings that produced it; the second one takes the
operators' own audit ledger, the most complete record of an engagement that
exists anywhere, and says whether its hash chain is intact before reading it.

## Why the rules were rendered, and what it found

A Sigma rule that nothing converts is a rule that exists only in this
repository. `defense/tools/render.py` runs every rule through pySigma -- the
reference implementation -- into SPL, Lucene, EQL and ES|QL, and writes the
result to `rendered/`. It found two defects that had survived every other
check in this pack:

* `umbra_lateral_session` used `1 of (a, b, c)`, which is in the Sigma
  specification and not in pySigma's grammar. It parsed as YAML, so nothing
  here could have caught it.
* both correlation rules referenced their members by *file name*, where the
  collection resolves references by the rule's `name` -- and neither rule had
  a `name` at all. They could not have run on any backend.

Both are fixed. `--check` is in CI, so the next one is caught the same day,
and [`RENDERING.md`](RENDERING.md) lists the four rule/target pairs no
backend can express.

The queries name the fields *in the rules*, and a stock deployment does not
have those names. [`MAPPING.md`](MAPPING.md) is the answer to "what is left
for me": every rule put through the pySigma pipelines that claim its
logsource, with each field measured -- renamed (`SourceImage` ->
`process.executable`), left alone, or belonging to a product no pipeline
covers at all (`linux`, `android`). When it was first written that was five fields and two products -- `linux`
and `android`, which no shipped pipeline covers at all. It is now one field:
[`pipelines/`](pipelines/) holds our own mappings for both, in the same YAML
format SigmaHQ ships, so a deployment can fork one for its own telemetry
without touching a line of Python. The remaining field, Zeek's
`entity_body`, is not a mapping problem at all -- it is a parser setting
(`HTTP::BODY`), and no pipeline can turn on a log the sensor does not write.

The document is generated, so that list cannot become a lie about what was
true six months ago.

## Reading a capture

`scan.py --memory` takes a minidump, a crashpad report or `logcat -d` output
and runs the behaviour rules over the *capture*: parsed, region by region, so
that a string split across two memory regions does not match, and with an
address that names the module it fell in (`ntdll.dll+0xd`) instead of an
offset in a file. A capture that cannot be parsed is scanned as raw bytes
with a note, because half a dump is still evidence.

## Run it

```
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
make test-defense                      # every check, the same ones CI runs
.venv/bin/python defense/tools/scan.py /path/to/a/suspect/host
.venv/bin/python defense/tools/scan.py --memory /path/to/host.dmp
.venv/bin/python defense/tools/audit_ledger.py verify /seized/audit.log
.venv/bin/python defense/tools/render.py --check
```

The first command is what CI runs. It fails when a rule does not compile,
when a rule no longer fires on the file that carries the artefact it
describes, when a rule fires on a file that only *talks* about the framework,
or when an indicator in `iocs.json` no longer appears in the source it cites.

## The three layers, and why each exists

**Protocol constants** (`umbra_protocol.yar`) are the strongest indicators in
the pack and the cheapest to maintain. The frame magic (`55 43`, version
`01`) and the HKDF label strings (`umbra/v1/bootstrap`,
`umbra/v1/session`, `umbra/v1/rekey`, `umbra/w1/attest`, the `p2p` and `vpn`
labels) are compiled into every implant, in every language, for every
transport. They survive a rebuild, a rename, a recompile with different
features, and — this is the useful part — they also appear in the **server**
and the **operator console**, so one rule covers the malware and the
infrastructure that speaks to it.

**Artefacts** (`umbra_implant.yar`, `umbra_android.yar`) are what the
implant leaves on a host: `~/.umbra/persist.state`, the staged copy under
`%LOCALAPPDATA%\Programs\<name>\<name>.exe`, the `io.umbra.` launchd label,
the Android package `io.umbra.beacon` with its four components and its
permission set. These are stronger evidence than a protocol string because
they only exist where the implant *ran*, and weaker evidence in one way: an
operator who names the artefact by hand hides them.

**Behaviour** (`umbra_behavior_memory.yar`, and all of `sigma/`) is the layer
that survives a rebuild with every string rotated. It is also the layer with
the most false positives, which is why every behavioural rule here names its
`falsepositives` and its `level` honestly, and why the telemetry map says
which source has to be *on* for the rule to see anything at all.

## Provenance, and why the JSON has a `source` field

Every indicator in `iocs.json` carries the file and the literal it was read
from, and `verify_pack.py` refuses to pass when the literal is no longer
there. The point is not bookkeeping: a threat feed tells a defender *what*,
and a detection engineer has to decide whether to *believe* it. Here the
answer is one `grep` away.

The file also lists what is deliberately **not** an indicator
(`excluded_on_purpose`): the browser User-Agent the beacon sends by default,
the absence of any domain or IP, the certificate. A pack that pads its IOC
list with strings that are true of a million hosts is a pack that gets
muted.

## What this pack does not do

* **It does not detect the team server.** The server is the operator's
  infrastructure; nothing here examines its HTTP responses or its TLS. A
  defender who has the server (a seized host, an image) has its own audit
  trail, which is far better than a rule: `umbra audit --verify` answers
  "was a line edited after the fact".
* **It does not cover every task in `docs/PROTOCOL.md`, and it says so per
  kind.** [`COVERAGE.md`](COVERAGE.md) is generated from the protocol
  itself: 108 task kinds, each with a verdict (`covered`, `partial`,
  `blind`, `out of scope`), the rule that covers it and the log that has to
  be on. The count today is 23 covered, 25 partial, 42 blind, 18 out of
  scope -- and the blind ones are blind for a reason written next to each,
  not because nobody looked.
* **It does not replace the telemetry map.** A rule without the source that
  feeds it is a paragraph. Read `telemetry/telemetry-map.md` section 5
  before deploying: it names the five gaps, including the one that matters
  most — a rebuild with every string rotated is caught by behaviour and by
  nothing in `yara/`.

## The limits, stated as limits

| Claim | Status |
|---|---|
| Every rule compiles | verified by `verify_pack.py`, on every run |
| Every rule fires on the artefact it describes | verified against this repository's own source |
| Every rule is quiet on the files that are not artefacts | verified, with the two documented text hits pinned by name |
| Every indicator is still in its source | verified |
| The pack detects a **deployed, unmodified** build | not verified: no live host was scanned while writing this |
| The pack detects a **modified** build | not verified, and by design only partly: see the gaps |
| The Sigma rules have been run against a real SIEM | not verified: they parse, and they follow the Sigma schema, but a field name (`entity_body`, `ComponentName`) is only as right as the exporter's |

The last three rows are the honest part. A detection pack that claims to have
been validated on real traffic without having been is worse than one that
says what it has not done.

## Licence and intent

Same licence as the repository (see `LICENSE`). The content is meant to be
copied into a defender's own rule repository, adapted to their estate, and
argued with. If a rule here is wrong for your environment, the `source` field
and the notes are there so that you can see exactly what it assumes.
