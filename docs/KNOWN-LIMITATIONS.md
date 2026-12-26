# Known limitations

> What UmbraC2 does not do, said before somebody discovers it in an
> engagement.  This page is deliberately the least flattering one in the
> repository; [`SECURITY.md`](SECURITY.md) §5 holds the twenty-nine-item
> cryptographic and operational list, and this page holds the four
> architectural ones an evaluator asks about first: tenancy, the single
> process, what has never been executed, and what the audit trail cannot
> prove.

Reviewed: 2026-10-31.

## 1. The tenancy and deployment model, declared

**UmbraC2 is a single-engagement server for a single organisation.**  It is
not multi-tenant, it does not isolate workspaces, and no part of the design
implies that it does.

| Question | The answer |
|---|---|
| One organisation, one workspace | **Yes.** Every deployment is one engagement with one team. |
| One organisation, several isolated workspaces | **No.** There is no workspace object, no per-workspace key, no per-workspace data file and no scoping of the store by anything but agent identity. |
| Several organisations on one server | **No.** A second customer needs a second server, a second PSK, a second vault key and a second audit ledger. Two servers on one host are fine; one server for two customers is not supported. |

What *is* separated inside a deployment, and what is not:

* **Separated:** operator identity and its token, the attribution of every
  audit line, the rate budget (40 calls/s per operator), the approval queue's
  requester binding (two-person rule), the presence lease of a console, and
  the second factor of each operator.
* **Not separated:** the data plane. A `viewer` sees every host, every task,
  every result, every artifact and every note of the engagement, because that
  is what a viewer is for. RBAC decides *what a role may do*, never *which
  rows a tenant may see*. There are no quotas per team, no per-team keys and
  no per-team export.

One consequence deserves its own line: **the dashboard authenticates as one
identity** — the first operator in the keyring (`firstOperatorToken` in
`cmd/umbra-server/main.go`). Everything done in the browser is attributed to
that operator, and it carries that operator's role. A deployment that wants
the dashboard to be its own audit identity should give it a dedicated
operator, which is the deployment's decision and not a feature of the code.

## 2. The single process: six questions, answered

The server is one Go process. There is no supervisor inside it, no
multi-process split and no worker pool that could outlive a crash of the
coordinator. The six questions an evaluator asks, with the answer the code
gives today:

1. **What does the main process do when a subcomponent fails?**
   It depends on *when* the failure happens.  At start-up, a listener that
   cannot bind, a TLS listener without a certificate, a store that cannot be
   opened and a config that does not validate are **fatal**: `link.Server.Start`
   returns the error, `run` returns it, and the process exits with the message
   (`listen … : bind: address already in use`).  After start-up the behaviour
   is per component: an `Accept` error ends that one listener and is logged
   (`accept failed`), while the others keep serving; the dashboard's `Serve`
   error is logged (`the dashboard stopped`) and the server continues; a
   background save failure calls the handler installed in `main`
   (`background state save failed`); a failed audit write is logged
   (`audit write failed`) and the RPC still succeeds.
2. **Is the failure logged?**  Yes, through `slog` to standard error, which
   the systemd unit collects.  The exceptions are the failures the code
   deliberately swallows: the hook runner's panic guard, and a shutdown
   error that is already a closed listener.
3. **Does it keep running in an inconsistent state?**  Yes, and the two
   dangerous cases are named.  State lives in memory and is written behind
   it, so a save that fails leaves the running server ahead of the disk until
   the next save succeeds.  The audit ledger can have **gaps**: `record()`
   documents that "auditing never fails an RPC", so a full disk costs a
   warning and a missing line, not a refused command.
4. **Is the state verified at restart?**  Partly.  The snapshot is
   schema-checked (`snapshotVersion`), a torn or unreadable current file falls
   back to one of three generations, an unreadable generation stops the open
   instead of starting empty, and a deployment with nothing on disk starts
   fresh.  On load, every agent is marked offline, every `delivered` task
   becomes `queued` again, and a schedule whose time passed while the server
   was down is pushed to the future.  What is **not** verified is the content:
   there is no checksum of `state.json` beyond JSON validity, and no `fsck`.
5. **What is the operator shown?**  The start-up warnings — armory signatures
   disabled, artifact store `encrypted=false`, second factor unsealed, ledger
   path, lab-use notice — and nothing live.  `/healthz` returns `ok`, and it
   is a liveness answer, not a readiness one: it does not know that the last
   save failed or that the ledger is not writable.  An operator without access
   to the server log cannot see the degradation.
6. **Is it the whole session or one component?**  The whole session.  A panic
   in the process takes every listener, every console and every queued task
   with it; there is no per-subsystem supervision.  The restart policy is the
   deployment's (`Restart=always` in the systemd unit), and it restarts the
   *whole* server: the consoles disconnect, the beacons reconnect on their
   next cycle, and the queue is recovered from the snapshot.  Measured cost of
   that restart is in [`BACKUP-RECOVERY.md`](BACKUP-RECOVERY.md) §3.

## 3. What has never been executed anywhere

| Thing | Why it is not verified | What would verify it |
|---|---|---|
| Rust beacon (44 files, 28.7k lines) | compiles on Linux, macOS and chacha targets; **Windows cross-compile fails**: `extern "system"` FFI blocks in `migrate.rs` cannot be imported across modules on `x86_64-pc-windows-gnu` in CI (21 attempts, all distinct errors); sandbox has no `rustc` so local verification is impossible | all Rust jobs green, then a release build for every target |
| Android implant (40 Kotlin files) | no JDK, no Gradle, no emulator; no test source set | `./gradlew test assembleDebug` on a runner, and one instrumented test |
| Armory signature path | package has 0 test functions; the check is off without `armory_key` | a signed and an unsigned module in a test, with the check on |
| Load, concurrency, soak | nothing above 200 sequential calls has been run | a concurrent client, thousands of sessions, a multi-hour soak |
| Upgrade of a live server | no drain, no rolling restart, no test of a beacon meeting a newer server | two builds, one reconnecting beacon, a written procedure |
| Restore from off-machine storage | only a `SIGKILL` and a restart over the same directory was drilled | the drill in `BACKUP-RECOVERY.md` §5, executed and dated |
| External anchor of the audit head | `audit.jsonl.head` sits on the same disk as the ledger | shipping the head to a second system and comparing it |
| Per-test scope records | no harness writes them | an engagement log that records the authorisation per test |
| CI as evidence | the workflow runs; `go server`, `go implant` and `protocol` are green; Rust Linux/macOS/chacha green, Rust Windows target and Android jobs red | all jobs green on one commit — the release gate |

### TLS is in the Go beacon and not in the Rust one

The Go beacon speaks TLS (`-tls off|ca|pin`, plus a client certificate for
mutual TLS).  The Rust beacon does not, and the reason is mechanical rather
than a choice: `Cargo.lock` is committed and CI builds with `--locked`, so a
TLS crate is a new dependency plus a regenerated lock file, and a lock file
generated on a machine that cannot reach crates.io is a lock file nobody
verified.  Until then the Rust beacon's traffic is AEAD-sealed but plain on
the wire, and the tunnel shape (`deploy/nginx-http-transport.conf`) is the
cover it has.  What would close it: `rustls`, a regenerated lock, and one
CI run showing the pinned handshake — the same three things the Go side
already has.

### Cover traffic, DoH and the older overstatements, corrected

What changed, and what the earlier text of this document (and of
`docs/EXTENSIONS.md`/`docs/OPERATIONS.md`) overstated:

* **Cover encodings are real.** The `png`, `js` and `css` profile
  encodings wrap the frames as hex inside a valid PNG (signature, IHDR,
  a `Comment` tEXt chunk, IEND, correct CRCs), a JS string constant and
  a CSS custom property. Both ends implement them (`media` and `bundle`
  profiles ship), and a tampered PNG CRC is refused. What this is not:
  steganography inside image *pixels*, and there is no per-request
  transform language, no prepend/append chains and no TLS fingerprint
  shaping. The profile is still the fixed directive set documented in
  `TRANSPORTS.md` §8.
* **DoH is Go-beacon only.** The server endpoint (`/dns-query`) and the
  Go beacon (`-transport doh|dns`) speak it; the Rust beacon refuses the
  transport by name, for the TLS reason above. The `/dns-query` route
  exists only when a DNS tunnel is configured.
* **Syscall resolution is hash-based by default.** `syscall.rs` resolves
  exports by FNV-1a hash of the name, and `syscall.resolve` accepts a
  `hash` argument so a name need not travel in the task. Other FFI in
  the implant (the `migrate.rs` Windows helpers) still resolves by
  string; hashing there is future work, not a claim.
* **The LOTL webhooks send, with bounds.** `lotl.slack`,
  `lotl.discord` and `lotl.telegram` deliver the shaped request over
  TCP (or TLS where the platform has it) and report the answer's
  status line; the response read is capped at 1 MiB. `phish.server`
  stands as a server until the implant dies, harvesting each
  connection's announced body bounded at 64 KiB.
* **`browser.creds` decrypts Chromium and modern Firefox.**
  Chromium logins are read from the profile databases with the
  `Local State` master key (AES-256-GCM v10/v11 values open for real;
  the strings heuristic remains as the fallback when a database does
  not parse). Firefox logins open through the profile's `key4.db`
  under the modern NSS schema (PBKDF2-HMAC-SHA256 + AES-256-CBC) with
  an empty master password. A set master password, or a legacy
  3DES-PBE key database, yields metadata only: hostname, encrypted
  account blob, password still sealed.
* **Lateral movement is command builders.** `winrm.exec`, `wmi.exec`,
  `dcom.exec`, `smb.exec`, `ldap.query` and `ssh.exec` build the
  platform's own command (`winrs`, `wmic /node:`, `schtasks /s:` …) and
  run it on the pivot, reading output back through an admin-share temp
  file. They run with the pivot's existing logon context: there is no
  pass-the-hash/pass-the-ticket plumbing and no credential object.
* **There is no in-memory .NET execution.** No CLR hosting and no
  `execute-assembly` task exist. The execution formats are COFF BOFs,
  reflective PE loads, and the manifest/WASM/script/shellcode loaders.

### EDR interfaces: AMSI/ETW bypass implemented (Windows only)

`implant/rust/src/evasion.rs` implements `amsi_bypass` (overwrites the first
byte of `AmsiScanBuffer` with `0xC3` via `VirtualProtect`) and `etw_bypass`
(looks up `NtTraceControl` via `LoadLibraryA`/`GetProcAddress`).  Both are
behind `#[cfg(windows)]`, use raw FFI through `migrate.rs`'s module-level
`extern "system"` blocks, and require no new crates.  The Go side has no
equivalent (AMSI/ETW are Windows-specific).  What remains: validation on a
named Windows build, since the sandbox cannot compile or test Windows
targets.

## 4. The audit trail: two questions an auditor will ask

**"What happens when the audit record cannot be written?"**  The command
proceeds and the failure is logged
(`audit write failed … cmd=… operator=…`).  This is a deliberate trade-off —
refusing every operator command because the disk is full would turn a logging
fault into an outage — but it means the ledger can contain a gap that no
chain check can see.  Gaps are detectable by comparing the ledger against the
server log and against the operator's own recollection, and not otherwise.
A deployment that needs better must make the ledger's disk failure a
deployment-level alert (the warning is in the journal) and must export the
ledger off the host.

**"How does an auditor detect a changed record?"**  `umbra audit --verify`
recomputes the hash chain from the file and compares the head to
`audit.jsonl.head`; an edited line breaks every line after it, and a truncated tail
disagrees with the anchor.  What this cannot catch is an attacker who can
write the whole data directory: they can recompute the chain and rewrite the
anchor together.  The trail is tamper-*evident* against partial modification
and tamper-*proof* against nothing.  Exporting the head to a system the
server cannot write is the missing half, and it is not implemented.

## 5. The honest summary

UmbraC2 is a working, tested reference implementation of a C2 protocol with a
hardened operator plane and a verification trail that names its own holes.
It is not an enterprise product, and the distance is exactly this page plus
[`SECURITY.md`](SECURITY.md) §5: no tenancy, one process, no measured load, no
upgrade drill, no external audit anchor, and a Rust beacon whose Windows
cross-compile target has never passed CI.
