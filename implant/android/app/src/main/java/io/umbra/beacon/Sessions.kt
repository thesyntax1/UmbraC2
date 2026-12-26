package io.umbra.beacon

import java.io.File
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The interactive sessions of the phone.
 *
 * A session is a shell that stays alive between tasks: the operator opens
 * it, writes into it, reads what came back, and closes it when it is
 * done.  The desktop beacon keeps the connection open and streams the
 * output as it arrives; the phone answers the way its loop works -- the
 * input task writes, waits briefly for the answer to settle, and returns
 * what the shell produced meanwhile.  Output that arrives while nobody
 * asks waits in the buffer of the session and travels with the next
 * input.
 *
 * The two streams of the shell are merged into one: the operator reads
 * a terminal, not two files.
 */
object Sessions {
    /** How much output a session keeps while nobody reads it. */
    private const val MAX_BUFFER = 64 * 1024

    /** One open shell and what it said. */
    class Stream(
        val process: Process,
        /** Everything the shell said since the last drain. */
        val buffer: StringBuilder = StringBuilder(),
        /** Whether the reader thread still runs. */
        val alive: AtomicBoolean = AtomicBoolean(true),
    )

    /** The sessions, by the id the operator holds. */
    private val sessions = HashMap<String, Stream>()

    /**
     * Start a shell.
     *
     * An empty `cmd` starts the shell of the platform, like the desktop;
     * a named one is the program to run instead.  Returns the id of the
     * session and whatever the shell said at once.
     */
    fun open(cmd: String): Pair<String, String> {
        val program = if (cmd.isEmpty()) "sh" else cmd
        val process = try {
            ProcessBuilder(program)
                .directory(File("/"))
                .redirectErrorStream(true)
                .start()
        } catch (t: Throwable) {
            throw IllegalArgumentException("session.open: $program could not be started: ${t.message}")
        }
        val stream = Stream(process)
        val id = "s-" + UUID.randomUUID().toString().take(8)
        val reader = Thread({
            try {
                val input = process.inputStream
                val chunk = ByteArray(4096)
                while (true) {
                    val read = input.read(chunk)
                    if (read < 0) break
                    if (read == 0) continue
                    synchronized(stream.buffer) {
                        stream.buffer.append(String(chunk, 0, read, Charsets.UTF_8))
                        if (stream.buffer.length > MAX_BUFFER) {
                            stream.buffer.delete(0, stream.buffer.length - MAX_BUFFER)
                        }
                    }
                }
            } catch (_: Throwable) {
                // The shell ended; the buffer keeps what it said.
            } finally {
                stream.alive.set(false)
            }
        }, "umbra-session")
        reader.isDaemon = true
        reader.start()
        synchronized(sessions) { sessions[id] = stream }
        return id to drain(id, waitMs = 300)
    }

    /**
     * Write to a session and return what it answers.
     *
     * The wait is the courtesy of a terminal: the answer usually lands
     * within a heartbeat of the question, so the input returns when the
     * stream has been quiet for a moment, and after two seconds at the
     * latest.
     */
    fun input(id: String, data: ByteArray): String {
        val stream = synchronized(sessions) { sessions[id] }
            ?: throw IllegalArgumentException("unknown session $id")
        if (!stream.alive.get()) {
            throw IllegalArgumentException("the session $id has ended")
        }
        try {
            stream.process.outputStream.write(data)
            stream.process.outputStream.flush()
        } catch (t: Throwable) {
            throw IllegalArgumentException("the session $id refused the input: ${t.message}")
        }
        return drain(id, waitMs = 2000)
    }

    /** End a session and take its shell with it. */
    fun close(id: String) {
        val stream = synchronized(sessions) { sessions.remove(id) }
            ?: throw IllegalArgumentException("unknown session $id")
        try {
            stream.process.destroyForcibly()
        } catch (_: Throwable) {
            // The shell is gone either way.
        }
    }

    /** The ids of the sessions that are open. */
    fun ids(): List<String> = synchronized(sessions) { sessions.keys.toList() }

    /**
     * Take what the shell produced, waiting a little for it to settle.
     *
     * The wait ends when the buffer has been quiet for 200 ms after the
     * first new byte, or when the deadline passes.
     */
    private fun drain(id: String, waitMs: Long): String {
        val stream = synchronized(sessions) { sessions[id] } ?: return ""
        val startSize = synchronized(stream.buffer) { stream.buffer.length }
        val deadline = System.currentTimeMillis() + waitMs
        var lastSize = startSize
        var quietSince = System.currentTimeMillis()
        while (System.currentTimeMillis() < deadline) {
            try {
                Thread.sleep(60)
            } catch (_: InterruptedException) {
                break
            }
            val size = synchronized(stream.buffer) { stream.buffer.length }
            val now = System.currentTimeMillis()
            if (size != lastSize) {
                lastSize = size
                quietSince = now
            } else if (size > startSize && now - quietSince >= 200) {
                break
            }
            if (!stream.alive.get()) break
        }
        return synchronized(stream.buffer) {
            val text = stream.buffer.toString()
            stream.buffer.setLength(0)
            text
        }
    }
}
