package dev.sharkdroid.hook

import android.content.Context
import java.io.File
import java.io.FileOutputStream
import kotlin.concurrent.thread

enum class HookMode(val arg: String) { SPAWN("spawn"), ATTACH("attach") }

/** App chosen for per-app capture and TLS key extraction. */
data class AppTarget(val pkg: String, val label: String, val uid: Int)

/** Runs the Frida host (friTap agent) as root for one app and collects its TLS key log lines. */
object HookManager {
    enum class State { IDLE, STARTING, HOOKED, FAILED }

    @Volatile var state = State.IDLE; private set
    @Volatile var pid = 0; private set
    @Volatile var keyCount = 0; private set
    @Volatile var log = ""; private set

    private var proc: Process? = null
    private val seen = HashSet<String>()
    @Volatile private var stopRequested = false

    /** Called on a worker thread whenever new keys were written. */
    @Volatile var onKeys: (() -> Unit)? = null

    fun isRunning() = proc != null

    fun start(ctx: Context, target: AppTarget, mode: HookMode, opts: List<String>, renames: List<String>, keys: File, onFail: (String) -> Unit) {
        if (proc != null) return
        val agent = Tools.agentFile(ctx)
        if (agent == null || !Tools.fridaHost(ctx).exists()) { state = State.FAILED; onFail(ctx.getString(R.string.msg_hook_missing)); return }
        state = State.STARTING; pid = 0; keyCount = 0; log = ""
        seen.clear(); stopRequested = false
        thread(name = "hook-root") {
            val p = try { RootHelper.startHook(ctx, target.pkg, mode.arg, agent, opts, renames) } catch (e: Exception) {
                state = State.FAILED; onFail(e.message ?: ""); return@thread
            }
            proc = p
            val err = StringBuilder()
            val errT = thread(name = "hook-stderr") {
                try {
                    p.errorStream.bufferedReader().forEachLine { l ->
                        synchronized(err) { if (err.length < 8192) err.append(l).append('\n'); log = err.toString() }
                    }
                } catch (_: Exception) { }
            }
            try {
                FileOutputStream(keys, true).use { out ->
                    p.inputStream.bufferedReader().forEachLine { line -> handle(line, out) }
                }
            } catch (_: Exception) { }
            try { p.waitFor() } catch (_: Exception) { }
            errT.join(1500)
            val rc = try { p.exitValue() } catch (_: Exception) { -1 }
            proc = null
            state = if (state == State.HOOKED || stopRequested) State.IDLE else State.FAILED
            if (state == State.FAILED) onFail(synchronized(err) { err.toString() }.trim().ifEmpty { "exit $rc" })
        }
    }

    private fun handle(line: String, out: FileOutputStream) {
        if (line.length < 3) return
        val body = line.substring(2)
        when (line[0]) {
            'K' -> if (body.length < 2048 && seen.add(body)) {
                out.write((body + "\n").toByteArray()); out.flush()
                keyCount++
                onKeys?.invoke()
            }
            'S' -> when {
                body.startsWith("attached pid=") -> pid = body.substringAfter('=').toIntOrNull() ?: 0
                body == "hooked" -> state = State.HOOKED
            }
        }
    }

    fun stop() {
        val p = proc ?: return
        stopRequested = true
        thread(name = "hook-stop") {
            RootHelper.stopCapture(p)
            Thread.sleep(5000)
            if (proc === p) { try { p.destroy() } catch (_: Exception) { } }
        }
    }

    /** Wait until the host exited (used before the key log is merged into the capture). */
    fun awaitStopped(timeoutMs: Long) {
        val end = System.currentTimeMillis() + timeoutMs
        while (proc != null && System.currentTimeMillis() < end) Thread.sleep(50)
    }
}
