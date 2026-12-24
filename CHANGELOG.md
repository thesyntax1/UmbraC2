# Changelog

Every line here is a commit in this repository, and nothing here is a promise
about a version that has not been built: the project has no tag yet, and the
release gate in [`docs/RELEASE-PROCESS.md`](docs/RELEASE-PROCESS.md) is **closed**.
So the entry below is `Unreleased`, and the heading will become `0.1.0` on the
day the gate opens and a tag is made — not before.

The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
versioning is semver with `0.x` until the gate has been open for a full cycle
(§2 of the release process). "Added" and "Changed" are the commands an operator
can type, "Fixed" is a fault that was found and closed by a test, "Security" is
a decision about the threat model, and "Known issues" points at the matrix row
rather than repeating it.

## [Unreleased]

The tree is at `0.1.0` in `implant/rust/Cargo.toml` and has never been tagged.
There is no released version, no published artefact and no supported platform;
this section is the record of what the tree does today.

### Added

**The server.** A C2 server that speaks one protocol to three implants over
several transports, with the state of an engagement in one file.

- the protocol: capability negotiation, a heartbeat, a version in every frame,
  and a conformance matrix the three implants are checked against
  (`docs/PROTOCOL.md`, `docs/SCHEMA-CONFORMANCE.md`);
- the transports: HTTP, DNS, mail, an object store, the layer-3 tunnel, the
  named pipe of the pivot, and IPv6 end to end for the transports, the pivot,
  the scan and the peer link (`docs/TRANSPORTS.md`);
- the pivot: relays, proxies, the chain of beacons, the peer handshake and its
  rekey, and the map of the doors a host can reach
  (`docs/PIVOTING.md`, `docs/EXTENSIONS.md`);
- the queue that can be trusted: limits, breakers, dead letters, the traces of
  a delivery, and a submit that is idempotent
  (`docs/OPERATIONS.md`, `docs/BACKUP-RECOVERY.md`);
- the operator workspace both web interfaces open with: a Cobalt Strike-style
  menu bar and toolbar, the sessions table in that tool's columns, one beacon
  console tab per session with the protocol's task kinds printed in it, a
  status bar naming the selected beacon, and CSV/JSON reporting exports on
  the dashboard (`console/README.md`, `server/internal/dash`);
- the team: presence that expires, the lease of a claim, the handover of an
  engagement, and the two-person rule on an approval
  (`docs/OPERATIONS.md` §5);
- the record: the audit log, the dossier of a host, the case file, the
  evidence files and the digest of each
  (`docs/OPERATIONS.md`, `docs/SCHEMA-CONFORMANCE.md`);
- the modules: the ABI of an extension, the sandboxed loaders, the migration of
  an old module and the stagers that carry one
  (`docs/EXTENSIONS.md`);
- the ledgers that outlive a run: the notes of the team, the baseline of the
  watched paths and its drift, the tripwires of the canaries, the sorting rules
  of new hosts, the welcome of a host, the silences and the wires
  (`docs/OPERATIONS.md`);
- the console: the shell, the workflow, the plan, the notebook, the dashboard
  that hears the events instead of asking for them, and the second factor
  before a session (`docs/RUNBOOK.md`, `docs/OPERATIONS.md`).

**The implants.** Three implementations of the same protocol, each in the
language that fits its host: Go (`implant/go`), Rust with the Windows and macOS
targets (`implant/rust`), and Kotlin for Android (`implant/android`).

**The repository itself.** A Go server that installs without root
(`tools/get_go.py`), a verification matrix that is generated rather than typed
(`tools/audit_matrix.py`), a release gate that is a table of nine conditions
rather than a green CI run (`tools/release_gate.py`), and eleven CI jobs plus
an emulator run.

**The defence pack.** Detection content for the framework, written from this
tree rather than from a sample, and held to the same gate as the product. It
lives in `defense/` and is not built into any artefact.

- five YARA rule files — the wire constants and the HKDF labels that survive
  every rebuild, the staged copy and the state directory, the build metadata of
  the ELF/PE/Go/Android artefacts, the Android manifest and permission set, and
  a memory-capture rule set for credential access, injection, persistence and
  screen capture (`defense/yara/`);
- nine Sigma rules — staged copy, three persistence families, credential
  access, injection, the HTTP check-in, the DNS tunnel and the Android install
  (`defense/sigma/`);
- `defense/iocs/iocs.json`: 56 indicators, each with the file and the literal it
  was read from, plus a list of the strings that are deliberately *not*
  indicators (the default browser User-Agent, every domain, the certificate);
- `defense/telemetry/telemetry-map.md`: which log sees which act, whether a
  stock host records it, and the five gaps;
- `defense/tools/verify_pack.py`: compiles every rule, checks that each rule
  fires on the file carrying the artefact it describes, that the artefact rules
  stay quiet on files that only mention the framework, and that every indicator
  is still in its source. `--check` in CI;
- `defense/tools/check_constants.py`: reads the magic, the labels, the default
  path, the state directory, the staged paths, the launchd label and the
  Android package out of the *code* and fails when the pack names a value the
  code no longer has;
- `defense/tools/scan.py`: the scanner a defender actually runs. It walks a
  host, prints each hit with the strings that produced it, and gates on
  severity with an exit code; `--memory` reads a minidump or a logcat
  properly (region by region, with the module an address fell in) instead of
  grepping bytes;
- `defense/tools/audit_ledger.py`: verifies a seized team-server audit ledger
  against its hash chain before reading it — `verify`, `summary`, `timeline`,
  `iocs`;
- `defense/tools/coverage.py` and `defense/COVERAGE.md`: all 108 task kinds in
  `docs/PROTOCOL.md`, each with a verdict, a rule and the log that has to be
  on. 23 covered, 25 partial, 42 blind, 18 out of scope, with the reason for
  every blind row written next to it;
- `defense/tools/render.py`, `defense/rendered/` and `defense/RENDERING.md`:
  every rule converted by pySigma into SPL, Lucene, EQL and ES|QL, plus two
  correlation rules (foothold chain, credential-then-lateral) that compile to
  a `multisearch`, a `sequence` and a DSL aggregation;
- `defense/tools/mapping.py` and `defense/MAPPING.md`: the deployment's own
  work list. Every rule is put through the pySigma pipelines that claim its
  logsource, and each field is measured with a one-field probe rule, so a
  rename (`SourceImage` -> `process.executable`) is reported as a rename
  rather than guessed from a diff. Today that is five fields and two products
  (`linux`, `android`) with no pipeline at all — the two findings the document
  exists to make;
- `defense/pipelines/`: our own field mappings (`umbra_linux_ecs`,
  `umbra_android_ecs`) for the two products pySigma ships no pipeline for, in
  Sigma's YAML pipeline format so a deployment can fork one. They close the
  "no pipeline at all" gap MAPPING.md had opened, and `render.py` now applies
  them, so the Linux and Android queries come out with `file.path` and
  `android.package.name` instead of field names no index has;
- `defense/tools/lint.py`: SigmaHQ's own validator classes, run offline. The
  tag validators are named and skipped instead of being herded around, because
  they download the MITRE ATT&CK feed and `sigma check --exclude` does not
  take; a green run prints the list it is a statement about;
- `tests/test_defense_pack.py` (65 tests), `tests/test_scan_memory.py` (10)
  and `tests/test_correlation_semantics.py` (9), which run the same checks
  inside `make test-py`, so a drifted rule fails the suite and not only the
  extra job. The memory tests build real
  minidumps (`tests/minidump_builder.py`) and check that fixture against the
  independent `minidump` library, so the parser is not graded by itself.

### Added

- **Rust beacon: 7 capability modules + unit tests** (`implant/rust/src/`):
  - `syscall` — Windows direct/indirect syscall resolution for EDR bypass
    (`syscall.resolve`, `syscall.list`);
  - `adcs` — ADCS ESC1–ESC8 certificate template detection via LDAP
    (`adcs.scan`, `adcs.status`);
  - `eventlog` — Windows event log clearing/surgical deletion
    (`eventlog.clear`, `eventlog.clear_all`, `eventlog.delete_by_id`,
    `eventlog.status`);
  - `icmp_tunnel` — ICMP echo covert channel (`icmp.send`, `icmp.recv`,
    `icmp.status`);
  - `cloud_escape` — GCP metadata, CI/CD env, package manager probes
    (`cloud.scan`, `cloud.metadata`, `container.escape`, `cicd.supplychain`);
  - `ai_agent` — LLM-driven post-exploitation suggestions (`ai.analyze`,
    `ai.suggest`);
  - `lotl_stager` — Slack/Discord/Telegram webhook C2 + phishing server
    (`lotl.slack`, `lotl.discord`, `lotl.telegram`, `lotl.status`,
    `phish.server`);
  - `hardware_payload` — Rubber Ducky / BadUSB / Wi-Fi Pineapple payloads
    (`hardware.ducky`, `hardware.wifipineapple`, `hardware.generate`).
  All declared in `lib.rs`, dispatched in `task.rs`, covered by unit tests
  and Sigma rules in `defense/sigma/`. `--locked` respected: no new crates,
  raw FFI + existing crates only. Windows-only modules documented in
  `docs/KNOWN-LIMITATIONS.md`.

- **The console** (`console/`, `make console`): a browser for both halves of
  the product. The commands page is generated from the CLI's own argparse
  tree rather than a hand-kept list -- 180 entries, 155 runnable -- so a
  command added to `umbra_cli` appears in the page and a flag added there is
  in the form. Every call goes through `POST /api/command`, which refuses a
  command that is not in the catalogue, an RPC that is not one of that
  command's own, and a missing required field, and then converts the form's
  fields through an explicit wire map before handing them to the same Python
  client the command line uses: the same role check, audit line, rate limit
  and frozen-engagement rule. The rest of the page is the detection pack --
  rules, indicators with provenance, coverage, telemetry, mapping, the
  rendered queries, the scanner and the seven gates. One HTML file,
  `http.server`, no build step and no `node_modules`; token authentication,
  bound to 127.0.0.1 by default. `tests/test_console.py` sends one legal call
  for every runnable command to the reference server and executes the page
  against a DOM shim, which is how a missing parenthesis that blanked the
  commands page was found before anybody opened it.
- **The console's fleet view.** `POST /api/fanout` sends one call to many
  hosts, eight at a time, and answers per host -- each one is its own call to
  the team server with its own role check and audit line, so a partial result
  is a real answer and the page says which hosts are done and which are not.
  `GET /api/agent?id=` reads eight panels about a single agent in one round
  trip (config, tasks, sessions, pivots, credentials, transports, alerts,
  events); a panel the server refuses says so and the rest keep working. The
  agents table links every id to that page, and the page links back.
- **The console remembers its own session.** `GET /api/history` is a bounded
  ring of what this process ran, with the answer and the milliseconds, filtered
  by command and by outcome; a dry run is not recorded, because nothing was
  sent. It is deliberately not the audit ledger: it lives in memory, dies with
  the process, and is not the record that survives a restart. A file on the
  console host listing every command an operator ran is a file worth stealing.
- **The console's menu meets the detection pack.** `Exposure` joins every task
  kind in the protocol to the coverage verdict `defense/COVERAGE.md` already
  writes, and follows the verdict to the rule's file: its title, level,
  logsource and the four rendered queries. `POST /api/rehearse` answers "what
  would fire for this kind on this host" before anything is sent -- it sends
  nothing and the history ring is checked to prove it. `This session` scores
  what the console actually ran against the same table, counting a blind kind
  ("nothing records it") apart from an unclassified one ("nobody decided"),
  because adding them would turn a hole in the table into a finding.
- **The stager is planned before it is built.** `POST /api/stager/plan` answers
  whether the server would refuse a stager and what `UMBRA_*` environment it
  would carry. The rules are not copied: they are read out of
  `server/internal/stager/stager.go`, so the console and the server cannot
  disagree. Four bugs came out of wiring it, all in the reading: a regex that
  stopped at the first closing brace made the object-store transport look like
  it carried no variables, a character class without a digit missed every
  `UMBRA_S3_*` name, and the page offered "the server's default" for a DNS
  domain the server does not default.
- **The console shows what a beacon said it can do.** `Capabilities` joins the
  `caps` each agent negotiated at hello to the kinds the protocol defines, in
  the three buckets that are different: a kind every host reports is safe to
  sweep, a kind only some report will half-fail a fan-out, and a kind nobody
  reports is a build that predates the feature -- not a host that refused.
  `Can I run this?` answers one kind at a time, which is the question an
  operator has *after* a form has already said `unknown command`.
- **The pack is checked against the code it describes.** Every indicator in
  `defense/iocs/iocs.json` names a file, a literal and a line; `Pack drift`
  checks all 56 and keeps "moved" (a comment above a constant) apart from
  "gone" (a rule a deployment will look for and never find). A pack collected
  on a working tree is reported as *not comparable* rather than as a
  revision mismatch, because a false finding on the revision teaches a reader
  to ignore the page.
- **The intersection is the finding.** `Blind spots` intersects the capability
  lists with the coverage table: not "42 kinds are blind" (true, inert) but
  "these hosts can run 84 acts and none of them leaves a trace". A kind silent
  on every host that has it is kept apart from one silent on only some, and a
  capability the protocol does not name is reported as *unscorable* rather than
  folded into silence.
- **The engagement's gaps are read off its own panels.** `What next` asks
  eight questions (does any host survive a reboot, is there a second host, what
  are the tripwires doing) and answers each from the panel it reads, with the
  call that would change a "missing". A check whose panel was **refused** is
  `unchecked` -- neither satisfied nor missing -- because a plan built on an
  unread panel says "you have credentials" about a vault nobody could open.
- **Deployment fit: the rule that will never fire.** `GET /api/deployment`
  reads each rule's `logsource` against `defense/telemetry/telemetry-map.md`'s
  own "Out of the box" column. A rule reading Sysmon 10 where no Sysmon runs
  parses, renders, passes CI, deploys, and returns nothing forever with no
  error anywhere; the page separates "needs a setting" from "needs a product"
  and reports a rule the map does not mention as `unknown` rather than ready.
  One rule in the pack -- `umbra_lateral_session` -- is in no row of the map.
- **The sequence.** `GET /api/timeline` assembles the console's ring, the
  server's ledger and the tasks that carry their own time into one ordered
  stream and splits it into episodes on a ten-minute gap. A source that did
  not answer contributes nothing and is named; an untimed row is shown last
  and counted, because placing it at the epoch would be a lie about the one
  thing a timeline exists to show.
- **The wall: the two halves in one frame.** `GET /api/matrix` reads the 38
  techniques out of `server/internal/attack/attack.go` -- the file the pack
  itself maps to -- and joins each technique's task kinds to their coverage
  verdict, so every square says both *can we run this* and *would anything see
  it*. Four states, four fixes: seen 20, partly 8, silent 10, unmapped 0. The
  columns follow MITRE's kill-chain order, which is written down in
  `matrix.TACTICS` because it is not the intuitive one (`discovery` follows
  `credential-access`, not `persistence`) and a test now pins it. The second
  axis is the engagement's: `attack.coverage` marks what this run has used, and
  a report that does not come back leaves `used` **null**, not zero -- "nothing
  ran" and "nobody answered" are different answers and this is the one place
  where the difference is the whole page.
- **Which host: the question asked one second before typing.** `GET
  /api/targeting` ranks the fleet for one kind and names the reason on every
  point -- online, idle, checking in every 5 s, build has the kind -- instead of
  handing back a bare number. Two faults the first run found are now the
  design: a host **without the kind is never chosen whatever it scores** (the
  first version picked an online host that could not shell over an offline host
  that could, because it ranked readiness when the question was capability),
  and **the list is sorted the way the sentence decides** (the table was sorted
  by score while the winner's reason was printed under a different row). A tie
  is reported as a tie: *host-1 and host-2 are equally ready for shell*.
- **The claim wall: what the rules say, against what the map has.**
  `GET /api/claims` compares each Sigma rule's `attack.tNNNN` tag -- a claim
  about what the rule catches -- with the technique-to-kind table in
  `attack.go`. The two had never met, and the three ways they disagree need
  three fixes: **both** (7) nothing to do; **inherited** (21) the square is
  green because its *kinds* are covered, not because a rule was aimed at the
  technique, which is the answer an auditor gets to "which rule catches
  T1113?"; and **off the map** (10) a rule claims a technique the wall does
  not describe at all -- `T1036` Masquerading, `T1053` Scheduled Task, `T1071`
  -- where either the map or the rule is out of step. A sub-technique tag
  claims its parent because the wall has no sub-technique rows, and a tactic
  tag claims nothing.
- **The price of a run.** `GET /api/noise` prices a task kind by how many
  rules it lights up, on the sensors the deployment table says exist. A
  verdict answers "does anything see this"; this answers "how much will it
  cost", and the two are not the same: `persist` is three rules on two
  platforms, `inject` is one, both merely "covered". The invariant the page
  keeps is that **a rule that cannot fire does not make a call quiet**: it is
  invisible to that rule instead, so the dark rules are counted apart and
  named with the setting each needs. Live, that separates 95 kinds that fire
  nothing from 35 that look watched and cannot be seen. A wildcard rule
  (`umbra_persistence_*`) is expanded against the pack rather than counted as
  one, and a deployment that does not answer prices every rule as live and
  says the estate is unknown.
- **The reach of a rule.** `GET /api/reach` joins a rule's `logsource:
  product` to each beacon's `os` -- the same vocabulary, never compared, so a
  fleet of Linux hosts showed Windows rules as live detection. Live: 2 Linux
  hosts, **3 of 12 rules can reach them**, 9 are *elsewhere* (a rule for
  another engagement, not a rule watching this one). A rule that reads a
  sensor (Zeek, a proxy) or a category with no product is *not platform-bound*
  and is counted apart rather than called "everything"; a correlation inherits
  the intersection of its members' reach; an `os` the console does not know is
  reported, not guessed; and an empty fleet prints "nothing to measure" rather
  than `0 of 12`.
- **A stager test that failed under load, and had nothing to do with the
  stager.** `TestThePOSIXStagerRuns` waits for the payload to write what it
  sees, but the payload writes it with a shell redirection -- which *creates*
  the file before `printf` fills it. The test stopped at the first successful
  `ReadFile`, compared a zero-byte file against the expected values, and
  reported "the beacon never saw the server" about a beacon that had run
  correctly. It passed 240 runs locally and failed in CI; the wait is now for
  **content**, not for existence.
- **The evidence.** `GET /api/evidence` grades the promise a rule makes with
  its `fields` list against the two files that answer it: the rule's own
  condition (a column it matches on must exist) and the telemetry map (the
  column an analyst looks at). 43 promised fields in the pack: 21 selected, 18
  surveyed from the same source, and **4 backed by neither** -- all on
  `umbra_lateral_session`, where the map names ports instead of
  `ComputerName`/`DestinationHostname`. That last class is a map gap as much as
  a rule gap, and the page reports which rather than deleting a column from a
  rule that probably needs it.

- **The Linux desktop, which used to be a refusal.** `screen`, `clipboard`
  and `keylog` answered *"that is a Windows or macOS capability"* on Linux --
  on a fleet that is Linux. They now work, because a Linux desktop is a stack
  of processes rather than an API: the capture is `xwd` / `import` /
  `gnome-screenshot` / `grim` (X11 and Wayland), the clipboard is the X11
  selection through `xclip` / `xsel` / `wl-paste`, and the key logger reads
  `/dev/input/event*` directly -- Linux has no event tap to hook, so it is a
  *reader* and the report says so. A missing tool names the tool; a headless
  host is a different answer from a workstation with no `xclip`.
- **`umbra_linux_desktop_capture`.** The rule the new capability needs: the
  three senses are now processes (or a device) and a process rule can read
  them, which is why `clipboard`, `keylog` and `keylog.file` moved from
  **blind to partial** in the coverage table and `T1056` (Input Capture) left
  the silent column of the ATT&CK wall. The rule is a *signal*, not a proof --
  the screen tools are ordinary desktop utilities -- and its durable signature
  is the second selection: a non-compositor process opening the input device.
- **A malleable HTTP traffic profile** (`UMBRA_HTTP_PROFILE`, `--http-profile`,
  `Server.HTTPProfiles`): the beacon and the server read the same directives
  (`method`, `uri`, `type`, `encode`, `header`) and the same built-ins
  (`stock`, `office365`, `cdn`, `health`). The path may place `{sid}` and `{n}`
  anywhere, the body may be `raw`, `base64` or `hex`, and the reply comes back
  in the encoding of the request. The stock profile is byte-for-byte the old
  channel, so an older beacon still reaches a newer server. `Host`,
  `Content-Length` and `Connection` belong to the transport and a profile may
  not set them. The refusal that mattered: the implant's own parser split
  `header Accept: text/html` on the first colon and refused every profile it
  shipped -- its test called `resolve(name, "")`, which never reached the
  parser. A Go test now reads the Rust source and parses the same strings, and
  it caught the bug.
- **The peer link over a Windows named pipe** (`p2p --action pipe --name`):
  the client half of a pivot that opens no port. `\\.\pipe\<name>` is a
  byte stream, so the peer hello, the keys and the frames above it are the TCP
  link's, unchanged: `tunnel::Link` and `serve_peer` became generic over the
  stream and a `ReadWrite` trait carries the two deadline calls the TCP socket
  has and a pipe does not. On a target that is not Windows the task fails with
  the reason instead of reporting a link it never opened. The console has a
  **Peer link** page; `p2p` is a CLI verb, and the coverage table says
  `partial` for it because a pipe leaves no connection for a sensor to see.
- **macOS, executed**: `--selftest` now calls every desktop capability and
  prints what happened (`screen`, `clipboard`, `keylog`, each `built` and
  `ran`/`failed` with a reason). A `macos-latest` job runs the tests, builds a
  Mach-O, and asserts those lines. What it still does not prove is written
  there too: a headless runner has no display, so capture and the event tap are
  verified to compile, link, load and call, and not verified to produce a
  picture on a logged-in desktop (`docs/BUILD-EVIDENCE.md` §4a).
- **Will it fire?** `GET /api/willitfire` folds the three axes (sensor,
  platform, technique) into one verdict per rule, because each page answered
  one part and a person had to read all three. On the demo fleet: **13 rules,
  0 can fire** -- 11 of them parse, render, pass lint, deploy exactly as
  written, and never fire, with no error anywhere. `unchecked` (a rule the
  telemetry map never mentions) is drawn apart and never rounded to live. A
  correlation takes the worst of its members, since Sigma gives it no
  logsource of its own.

### Changed

- Ten Sigma rules, not nine: `umbra_lateral_session` is a member of the
  credential-then-lateral correlation, and the two correlation rules live in
  `defense/sigma/correlation/` because Sigma's correlation schema has no
  `logsource` and no `detection` — a deployment that copies `sigma/*.yml`
  must not inherit a file its backend cannot parse.
- `PyYAML` moves to 6.0.4 and pySigma, its Splunk and Elasticsearch backends
  and `sigma-cli` are pinned in `requirements-dev.txt`; the hashed lock was
  regenerated and installed from scratch to check it.
- The verification matrix is generated: `docs/VERIFICATION-MATRIX.md` and
  `docs/VERIFICATION.md` are written by `tools/audit_matrix.py --write` and CI
  fails when they are stale.
- The release process is a gate of nine conditions, seven of which CI cannot
  answer; a green matrix is one row (`docs/RELEASE-PROCESS.md`).

### Fixed

- **Three Rules Described Something They Did Not Match On.** SigmaHQ's
  `DanglingDetectionValidator` — the check `sigma check` would have run if its
  network validators could be switched off — found a selection that the
  condition never referenced in three of the ten rules: the HTTP check-in
  described the beacon's 162-byte body and fired on any POST to the path, the
  injection rule described its target processes and fired on any remote thread
  from the staged copy, and the credential rule described a caller it could
  not match on. The size and the targets are in the conditions now; the caller
  is in `fields:`, which is what it was for. The rendered queries and the
  mapping were regenerated from the fixed rules.
- **The scanner took 31 seconds on 60,000 files**, which is nine minutes on a
  host with a million. Two of the build-fingerprint rules imported YARA's
  `elf` and `pe` modules; a module is evaluated for every file, so a text file
  was being parsed as an ELF image, at 0.393 ms per file against 0.012. The
  conditions are magic bytes now. Together with a dereference that only
  happens under `--follow` and a skip for files the magic-gated rules cannot
  match, the same tree scans in 4.5 s, or 3.1 s with `--jobs 2`, with the same
  five hits.
- **Counting the tests in this file was wrong.** It said 74 for
  `test_defense_pack.py` when the file had 31 test functions (60 with
  parametrisation). The numbers above are from `pytest --collect-only`.
- **Two Rules Could Not Convert, and Nothing Here Could Have Noticed.**
  `umbra_lateral_session` used `1 of (a, b, c)` — the form the Sigma
  specification shows and pySigma's grammar rejects — and both correlation
  rules referenced their members by file name where the schema resolves the
  rule's `name`, which neither rule had. Both parsed as YAML and passed every
  validator in this pack. `defense/tools/render.py` is the converter that
  found them, and `render.py --check` is what keeps them converted.
- **The protocol rule fired on a Go compiler.** The frame-header pattern was
  `55 43 ?? 01`, four bytes, which occurs five times in 28 MB of ordinary
  compiled code. Found by pointing the new `scan.py` at a real directory;
  the pattern is now the eight-byte header the parser accepts, measured at
  zero hits across the Go compiler, the Go driver, bash and CPython.
- **The scanner said nothing on a clean tree**, because `--quiet-clean`
  defaulted to true and made the summary unreachable — indistinguishable
  from a crash. The flag is now `--quiet` and the default prints one line.

The faults below were each found by a test written before the fix, and each
fix is a commit whose message says what the test saw. They are listed because a
`0.1.0` that carries the first of them is a different thing from one that does
not.

- **the Windows stager** started a beacon that could not work: the arguments
  were quoted as one literal argument, so every Windows stager exited at once;
- **the digest of a stager** was printed rather than checked, `sha256sum` was
  assumed on macOS where it does not exist, and the payload was deleted before
  the shell had read it, which failed six times in ten;
- **a template argument** changed type after a restart: a number written as
  `int` came back as `float64`, and the beacon silently ran with its own
  default;
- **the sorting hat** held the shelf still under its lock while one host's store
  was read, and could hang the same tag on one host four times;
- **a watched path that was still missing** reported a drift on every look, and
  a watch could be replaced by an entry carrying its id;
- **five more ledgers** believed the counter in their file, and five of them
  read a file from a newer build in part and wrote it back without the entries
  they did not understand;
- **the Windows beacon** could do nothing at all: every command went to
  `/bin/sh`, which does not exist on the host it was compiled for, so the shell
  task, the senses and the forensics all answered "cannot find the file";
- **`wipe.self`** left the binary on the host: the line that removes it was
  written for a POSIX shell and handed to `cmd.exe`, which has no `sleep`;
- **the layer-3 tunnel** forgot the newest replay counter and could hand out an
  address outside its own network;
- **the DNS tunnel** lost an answer, closed a channel twice, accepted an empty
  agent and grew a buffer without a bound;
- **the COFF loader** had three rules a test now pins: the section it may write,
  the export it may call, and the armory description built on both;
- **the dashboard** asked for events on a timer instead of hearing them;
- **the file of a host** counted a task that stopped as a task that waits: a
  task the store had cancelled, given up on, or let expire appeared in the
  "waiting" count, so the page told an operator to plan for answers that were
  never coming -- and the health of the host graded it on the same count.  The
  states are now read in one function, `dossier.Classify`, and the page names
  the work that stopped beside the counts;
- **the page of a host the server had never seen** printed `(, )` where its
  operating system should be, a bracket with a comma in it that read as a fact,
  and an empty state printed as an empty string;
- **the watched paths** were carried from the baseline into the dossier and out
  on the wire, and printed on no page: the console showed the tripwires and the
  requests and never the paths whose drift is work;
- **the beacon's key** was read from the file when `-psk` and `-psk-file` were
  both set, and nothing was said: a host whose unit file still carried the old
  key dialled with it, was refused, and never checked in.  The two shapes are
  one key when they agree and an error naming both flags when they do not;
- **the records a beacon reports** -- the persistence it installed, the posture
  it sees, the tags of the operator, the routes of the pivot, the vault of the
  credentials -- had no test at all, and they are the fields the file of a host
  is built from.  The setters keep a copy now and the getters hand out a copy:
  a record kept by reference is a record the caller can change after the store
  has saved it, with no event, no lock and no save.  The store goes from 45% to
  62% of statements;
- **the freeze of an engagement** had no test, and it is the one place where a
  refusal is the feature.  The rules are pinned now: a reading is never refused,
  or an incident cannot be understood; the command that lifts the lock is never
  refused, or the lock is final; a lock with no end is not swept by a clock,
  because the person who set it meant it; and a lock whose moment passed but
  which no sweep has lifted yet keeps refusing, because the gap between a lock
  ending and a lock being lifted is a window the lock exists to close;
- **the tunnel that carries a frame over DNS** had no test in the server: the
  stream a session writes to was only exercised through the agent's binary, so
  the rules the server relies on were assumed.  They are pinned now.  A write
  that finds the agent busy waits instead of dropping the frame -- up to
  `DNSWriteTimeout`, polling every `DNSWritePoll` -- and gives up with the
  agent's error when the wait runs out, because the alternative is a command
  that vanished into a tunnel with nothing said.  Any other error returns at
  once: a closed tunnel is closed, and waiting on it is waiting for nothing.  A
  read of a closed tunnel is an error and not zero bytes, because zero bytes is
  a frame, and a `nil` one at that.  The frame the agent pushed with a four-byte
  length in front is the frame the session reads, byte for byte, and a frame
  over `MaxFrame` is refused while the tunnel stays usable for the next one.
- **the scope list of an operator could not be written at all** through
  `operator_token_env`: the entries of the variable are separated by commas and
  so were the scopes, so `name:role:agents.list,dossier.get:token` was cut at
  the first comma, and the first scope became the token of an operator who had
  no role of his own.  The scopes of one entry are now joined by `+`, which is
  one character an operator has to learn and the whole of the bug; a list
  written with commas still stops the server, because the entry it makes has a
  three-letter token;
- **the configuration had no test of its own**: `Load` was 0% covered, so the
  four shapes of an operator entry, the file that overrides the defaults, the
  environment that supplies the keys, the per-agent keys bound to their id, the
  vault and artifact keys, the redacted print and the rule that an engagement
  needs an admin were all assumed.  They are pinned; the package goes from 28%
  to 75% of statements and `Load` to 100%.  Three mutations -- dropping the
  environment key, joining the scopes by comma again, and removing the admin
  rule -- are each caught by a test;
- **the dashboard had no test of its endpoints**: the token, the policy and the
  hash of the page were covered, and the seventeen panels that show the
  engagement were not.  They are covered now, over the real hub and an
  in-memory store: every panel answers 200 with a list and a count that
  matches it; read-only still reads and refuses every write as forbidden;
  every write is a POST; a body that is not JSON, that is missing its field or
  that is larger than the endpoint promised to read is refused before it is
  used; a command runs with the role of the dashboard and not with a role of
  its own; a command the role table refuses keeps the reason in the answer; a
  submission really queues the task and names it; `/metrics` is a format a
  scraper accepts, line by line; and every path that carries a fact about the
  engagement is refused without the token, including one that does not exist.
  `Serve` itself is covered too -- the token guard, the bind error, the
  listener answering, and the socket being gone when the context ends.  The
  package goes from 30% to 85% of statements.  Three mutations -- dropping the
  read-only check, passing an admin role to the dispatcher, dropping the HELP
  lines of the metrics -- are each caught;
- **the life of a task had no test past its submission**: `NextTasks`,
  `CompleteTask`, `CancelTask` and the two gates in front of them are what
  every beacon calls every cycle, and nothing here asked them a question.  The
  rules are pinned now.  A task is delivered exactly once, and a check-in for
  two gets two and leaves the rest; a check-in for zero gets one, because a
  beacon that asks and is given nothing looks like an idle server.  A quiet
  server hands out nothing, refuses new work with the reason, keeps what was
  already queued, and its window closes by itself.  A hold stops the queue of
  one host and not the submission, expires by itself, and is lifted once --
  the sweep is what removes it from the list, and the queue does not wait for
  the sweep.  An open breaker hands out nothing, and one success closes it.
  A cancellation of a delivered task queues the frame the beacon reads and
  takes once; a cancellation of a task that was never delivered queues
  nothing, because the beacon never saw it; a cancellation of an id nobody
  knows answers false.  A result or a chunk for an unknown task is dropped
  without inventing one, and the hub keeps working after it.  A stream is
  appended in order with the running size, a chunk that is not UTF-8 is
  flagged instead of mangled, and a cadence outside 1..86400 or 0..90 is
  refused.  The dead letter queue is reached the only way the server reaches
  it -- a delivered task the beacon never answered, swept after its bound --
  and what is parked keeps its kind, its attempts and the reason.  The
  branch of `CompleteTask` that parks a failure as it arrives has its own
  test too, and its own policy: it fires when the answer that failed arrives
  after the task has been delivered as many times as `max_attempts` allows,
  which with the default of three never happens and with a policy of one is
  every failure -- and that is the policy a deployment that says "no task of
  mine runs twice" sets.  The package goes from 13% to 34% of statements and
  the four gates above are each caught by a mutation;
- **the artifact store had no test of the store**: the clear blob, the sealed
  blob, the wrong key and the sealed index were covered, and every upload,
  every download and every removal was not -- which is all of what an operator
  does with it.  The rules are pinned now.  Two uploads of the same bytes are
  one blob and both names read it; the index outlives the process and lists by
  name; a chunked upload arrives in order, is not an artifact until it is
  finished, refuses a repeated offset, a gap and a chunk over the limit, and a
  second `Begin` starts over instead of resuming; an abort and a remove drop
  the pending upload with the file; a chunk for a name that is already stored
  starts a new version while the old one stays readable until it is finished;
  a removed name takes the blob only when no other name uses it; `ReadRange`
  clamps past the end and a review of its five shapes; a restart forgets the
  half-written uploads; the name rule holds on the chunked path and not only
  on `Put`; a wipe empties the index, the blobs and the pending buffer and the
  store works afterwards; a sealed store uploads, downloads and ranges the
  same way, and a clear store refuses to open a directory whose index is
  sealed instead of coming up empty over blobs it cannot name; `Put` keeps the
  creation time of a name it replaces.  The package goes from 48% to 88% of
  statements and four mutations -- an unchecked offset, a recovered blob, a
  name check dropped from `Begin`, a `Put` that forgets its creation -- are
  each caught;
- **the command line had no test of its own**: `-version`, `-gen-psk`,
  `-gen-token`, `-gen-config`, `-gen-spki` and the overrides of the listeners
  are the first thing an operator runs, and none of them was asked a question.
  They are pinned now: the version names the protocol as well as the server; a
  generated key is 32 bytes of hex and two calls are two keys; the
  configuration `-gen-config` prints is a file `config.Load` accepts; a file
  that is missing, is not JSON or does not validate is an error and not a
  panic; `-gen-spki` prints the hex SHA-256 of the SubjectPublicKeyInfo, it is
  the value the validator of the configuration accepts, and a path that is not
  a certificate is refused instead of printing a fingerprint of nothing; the
  overrides win over the file and an empty flag leaves the file alone; and the
  artifact store is opened where the state file says, sealed when the
  configuration has a key.  `run` is `runWith(fs, out)` so that a test can give
  it its own flags and a buffer -- the process flags parse once, and half of
  these flags are answered by what they print.  The package goes from 28% to
  35% of statements and three mutations -- a key of sixteen bytes, a version
  without the protocol, an empty flag that clears the log level -- are each
  caught;
- **the runtime keyring had no test between the configuration and the
  handshake**: the rotation and the overlap were pinned, and the keyring that
  is built out of a configuration was not.  It is now: the fleet key, the
  per-agent keys in the order of their ids, the role, the scopes and the
  expiry of every operator, and the copy that keeps the keyring from changing
  under the server when the caller edits the configuration it was built from.
  An expired operator is not a candidate and does not authenticate; a
  per-agent key is bound to its id, refuses a short key and an empty id,
  replaces one host's key and not another's, and a removal is a removal.  A
  new analyst is created by `tokens.rotate` only when it brings a token, and a
  typo in the role or in a scope leaves no operator behind.  The scopes and
  the expiry are replaced with the token in one call, the old token keeps
  working for the overlap and the new one works at once, `Touch` moves the
  last use of one operator and of no other, and `RemoveOperator` is not a
  refusal that may pass.  The package goes from 50% to 92% of statements and
  four mutations -- a shared slice, an expired candidate, a creation that
  silently succeeds, a removal that leaves the entry -- are each caught.  The
  list `Operators()` gives the server its own view *with* the tokens in it; a
  caller that answers a console has to drop them, which `tokens.list` does,
  and the comment on the method says so now;
- **the persistence record was replaced while its own comment said it was
  merged**: `SetPersistence` copied the report over the record, so a beacon
  that reported one technique erased the label the operator had given another,
  and the `persist.updated` event counted a record that was the report and not
  the coverage.  The merge is real now, and it is by technique: a field the
  beacon reports is the beacon's, because the host is the truth; the label the
  operator gave an entry survives a report that does not carry one, because the
  beacon does not know it and would erase it with every check-in; a technique
  the report no longer names is gone, because the merge is within one report
  and not a union across them, and an erased entry that lived for ever would
  make the coverage a list of things that may not be there; and a report that
  names one technique twice is one entry, the first one winning.  Four
  mutations -- a label not carried, a union of reports, a repeated technique
  kept, a record that is the report again -- are each caught;
- **the role table had three tests and no test of its contract**: the ordering
  of the roles and a handful of commands were pinned, and `Known` and
  `Commands` were not covered at all.  The properties a new command depends on
  are pinned now.  An unknown command requires an admin -- which is failing
  closed, and the only reason a new RPC is safe to deploy before its entry is
  written -- and no operator and no viewer may call it.  Every entry of the
  table is a name a scope can be written with (`Known`), a role the keyring
  accepts, and `MinRole` of the entry itself, so the table cannot hold a
  command of the wrong shape.  The capability list of a role is exactly the
  table filtered by the role, in both directions: a console cannot be offered a
  button the server refuses, and a grant the table makes cannot be missing from
  `whoami`.  The role list is the three the console knows, ordered most
  privileged first, and a role is not case-insensitive.  The table has 154
  entries for the 152 commands of the dispatcher -- `agents.exit` and
  `approval.deny` are handled with a sibling in one `case` -- and no command of
  the dispatcher is missing from the table.  The package goes from 71% to 96%
  of statements and four mutations -- an unknown command open to a viewer, a
  `Known` that answers yes to everything, a capability list that ignores the
  role, a table that loses an entry -- are each caught;
- **a broken chain of custody said the same event twice**: `Chain` added the
  sequence number of an event once for a link that does not fit and again for a
  hash that does not match, so a chain that broke at one event reported
  `[1 2 2]`.  The list is what the console prints as "the chain breaks here",
  and one event is one place in the story; it now holds one number per event.
  The chain has its own tests as well, from the side of the numbers it returns:
  which event breaks first, that every event after an edit is broken and none
  before it, that a removal and an edit are two different breaks, that an empty
  chain has no head and no break, and that the first event hashes over an empty
  prefix, a separator and its own canonical bytes -- a third party with the
  file can recompute it.  `Touch` writes the story of the evidence and refuses
  a case that is not there and a case that is closed; `HashBytes` is the same
  hash the case carries; `SetPath` is what makes `Path` the answer to "which
  file do I hand over".  The package goes from 69% to 84% of statements and
  four mutations -- a duplicated number, an unchecked link, a missing
  separator, a `Touch` that writes nothing -- are each caught;
- **the end of an engagement had no test**: `Wipe` is the one call that
  destroys the record of every machine that was touched -- the agents, the
  tasks, the schedules and the vault -- and nothing asked it a question.
  Pinned now: the four are gone and the three numbers it returns are what it
  really removed; a second wipe is three zeroes and not an error; the store is
  usable afterwards and the next task gets an id that the wiped file cannot
  still hold; and the wipe is on the disk, so a restart does not bring the
  engagement back.  The five counters every panel is built out of are pinned
  too, including the boundary that a cancelled task is neither pending nor
  done and that an empty store answers five zeroes of the type the console
  reads.  `MarkOffline` has its own test, because the difference it makes is
  the one that keeps a sleeping fleet out of the alerting: a host that just
  checked in is not offline, an unknown host is not marked, and the state the
  store set itself is the one it honours.  One thing the tests found and did
  not change: `UpsertAgent` overwrites the `State` of an agent it has never
  seen with "online", so a report cannot take a host out of the inventory by
  asking -- the rule is pinned as it is.  The package goes from 62% to 66% of
  statements, with `Wipe`, `Stats` and `MarkOffline` at 100%, and four
  mutations are caught;
- **the frame framing of a chained pivot had no test**: the pivot package
  cannot import the link package, so it reads and writes umbra frames itself,
  and `wireStream` -- the twelve bytes of prelude and the body behind them --
  was covered at zero.  A reader there that disagreed with the writer by one
  byte would turn every chained tunnel into a stream of garbage and no test
  would have said so.  Pinned now: a frame survives the stream whole and in
  order, including an empty body, a one byte body and a body of `MaxBody`; a
  frame cut at any of five places is an error and not a frame with the bytes
  that arrived; a wrong magic is refused in both of its bytes; a frame that
  claims to be over the bound is refused from the prelude alone, without
  waiting for a body it will never read; the bound is inclusive; eight writers
  of one tunnel lose no frame and share none; and the write is one critical
  section -- the test holds the first write inside the writer and shows that
  the second one has not reached the writer yet, which the race detector
  cannot see because the interleaving is legal and the format is what breaks.
  The four mutations -- a short read, a lax bound, an unchecked magic, a
  dropped lock -- are each caught, the last one only by the held-writer test;
- **a burned host and a quiet window** are the two refusals in front of every
  task, and neither had a test: the gate that stops work for an agent the
  operator burned, and the one that stops it during a maintenance window.  Both
  have one now, beside the capability check and the backlog limit -- including
  the decision that an agent which declared no capabilities is trusted with
  every kind, because a beacon built before the hello carried them can still do
  the work;
- **the prelude of a frame** was read field by field with one test behind it --
  a concatenated buffer -- and every field of it is a number the sender chose.
  The twelve cleartext bytes in front of every frame are now tested on their
  own: the length is bounded before it is allocated, a reserved byte that is set
  is refused, a suite this build does not have is named in the error, and the
  names of the types and the suites are pinned to the numbers of
  `docs/PROTOCOL.md`.  The package goes from 41.9% to 98.8% of statements;
- **the peer link of a chained pivot** refused a handshake and left the stream
  open: the other server, holding a legitimate key and a beacon that answered
  the callback, waited on its read for its own timeout -- the hop was taken over
  by the server eventually, but the refusal was silent until it was.  The
  refusing side closes the stream now;
- **a SOCKS5 reply with no listener behind it** carried the address `0.0.0.0`,
  which is the SOCKS5 way of saying "no address" and also a true statement about
  every interface of the proxy: the reply of a *refused* connection was telling
  the client where the proxy was bound on the whole network.  It says the
  loopback now, which is the only thing a server can be sure of;
- **the dashboard's role** was read from a different operator than its token:
  the token was the first operator by name and the role whichever the map
  handed over first, so a viewer `alice` beside an admin `bob` gave the
  dashboard alice's token with bob's authority.  Both come from one function
  now, and an operator with no token is skipped by both.

The tests themselves are in the same list when they fail for their own reason:

- **the chained-pivot tests waited for the wrong host**: they waited until the
  *second* agent reported its peer address and then opened a pivot through the
  *first*, which on a slow runner had not checked in yet -- the server answered
  `unknown agent`, and the test read as a fault in the server.  Both wait for
  both now, and for the peer address of the agent whose `p2p` they read.  The
  flake was reproduced by delaying one agent's registration by 1.5 seconds.

### Security

- The release gate is closed and stays closed in every document that could be
  read as a claim: no tag, no artefact, no "beta", no supported platform
  (`docs/RELEASE-PROCESS.md` §1).
- The threats the project decided about — the state file, the transports, the
  implants and the console — are recorded with the decision and its cost in
  `docs/SECURITY-DECISIONS.md`, not inferred from the code.
- `prompt.md`, the internal specification of the project, was removed from the
  tree.

### Known issues

The source of truth is [`docs/VERIFICATION-MATRIX.md`](docs/VERIFICATION-MATRIX.md)
and the gate table; this list is a summary and it is not allowed to disagree
with them.

- The gate is **closed**: conditions 5 to 9 of `docs/RELEASE-PROCESS.md` are
  not met (a recorded run of each platform's binary, the Android unit tests, the
  protocol conformance harness, the persist/transport findings, and the
  provenance of this file's own sibling — a signed artefact).
- **No artefact is signed and there is no provenance attestation.** A release
  without a signature is a download from a stranger; §2 of the release process
  names exactly what a release must state, and none of it exists yet.
- The Windows tests in `implant/go/internal/beacon` have never run: there is no
  Windows host in the build environment, so what is verified is that the package
  builds, vets and links its test binary for `windows/amd64`.
- Runtime on macOS and Android is **NOT VERIFIED**; Android is compiled and run
  on an emulator, which is not a device.

[Unreleased]: https://github.com/thesyntax1/UmbraC2/commits/HEAD
