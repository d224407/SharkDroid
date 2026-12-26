package dev.sharkdroid.hook

import android.content.Context
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Talks to the root helper (libwsexec.so) via `su -c '<path>'`.
 * The request (command + arguments) is written to the helper's stdin as NUL-separated
 * tokens, so user input never reaches a shell.
 */
object RootHelper {

    class Result(val exit: Int, val stdout: String, val stderr: String)

    private fun encodeRequest(cmd: String, args: List<String>): ByteArray {
        require(args.size <= 8)
        val out = ByteArrayOutputStream()
        fun tok(s: String) {
            val b = s.toByteArray(Charsets.UTF_8)
            require(b.none { it.toInt() == 0 }) { "NUL in argument" }
            out.write(b); out.write(0)
        }
        tok("WSX1"); tok(cmd); tok(args.size.toString())
        args.forEach { tok(it) }
        return out.toByteArray()
    }

    fun startProcess(ctx: Context): Process {
        val pb = ProcessBuilder("su", "-c", Tools.shellQuotedPath(Tools.helper(ctx)))
        pb.redirectErrorStream(false)
        return pb.start()
    }

    /** Run a short helper command and collect its output. */
    fun run(ctx: Context, cmd: String, args: List<String> = emptyList(), timeoutSec: Long = 20): Result {
        val p = try {
            startProcess(ctx)
        } catch (e: Exception) {
            return Result(-1, "", "su: ${e.message}")
        }
        val errBuf = StringBuilder()
        val errT = thread(name = "su-stderr") { errBuf.append(readAllText(p.errorStream)) }
        val outBuf = StringBuilder()
        val outT = thread(name = "su-stdout") { outBuf.append(readAllText(p.inputStream)) }
        try {
            p.outputStream.use { it.write(encodeRequest(cmd, args)); it.flush() }
        } catch (_: Exception) { }
        val done = p.waitFor(timeoutSec, TimeUnit.SECONDS)
        if (!done) p.destroyForcibly()
        outT.join(2000); errT.join(2000)
        return Result(if (done) p.exitValue() else -2, outBuf.toString(), errBuf.toString())
    }

    /** Start a capture; caller owns the returned process (stdout = pcapng stream). */
    fun startCapture(ctx: Context, iface: String, filter: String, snaplen: Int, uid: Int? = null): Process {
        val p = startProcess(ctx)
        val os: OutputStream = p.outputStream
        val args = arrayListOf(iface, filter, snaplen.toString())
        if (uid != null) args += uid.toString()
        os.write(encodeRequest("capture", args))
        os.flush()
        return p
    }

    /**
     * Start the Frida host for [pkg]; caller owns the process (stdout = key log records).
     * [renames] is which of the known fridapatch stealth renames to apply (see
     * Settings.stealthRenames / helper/fridapatch.cpp) - empty disables fridapatch entirely.
     */
    fun startHook(ctx: Context, pkg: String, mode: String, agent: File, opts: List<String>, renames: List<String>): Process {
        val p = startProcess(ctx)
        val args = arrayListOf(pkg, mode, agent.path, opts.joinToString(","), renames.joinToString(","))
        p.outputStream.write(encodeRequest("hook", args))
        p.outputStream.flush()
        return p
    }

    /** Ask the helper to stop the capture (it sends SIGTERM to dumpcap). */
    fun stopCapture(p: Process) {
        try { p.outputStream.write('q'.code); p.outputStream.flush() } catch (_: Exception) { }
        try { p.outputStream.close() } catch (_: Exception) { }
    }

    private fun readAllText(s: InputStream): String = try {
        s.bufferedReader().readText()
    } catch (_: Exception) { "" }
}
