package dev.sharkdroid.hook

import android.os.ParcelFileDescriptor
import java.io.File
import java.io.FileInputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.concurrent.thread

/**
 * TLS secrets for tshark: the key log is injected as a pcapng Decryption Secrets Block right
 * after the section header and interface blocks, so tshark decrypts in a single pass.
 */
object PcapngSecrets {
    const val NEED_MORE = -1
    const val INVALID = -2
    private const val SHB = 0x0A0D0D0A
    private const val IDB = 1
    private const val DSB = 10
    private const val TLS_KEYLOG = 0x544c534b

    /** A little-endian DSB carrying an NSS key log. */
    fun block(keys: ByteArray): ByteArray {
        val total = 20 + keys.size + (4 - keys.size % 4) % 4
        val b = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(DSB).putInt(total).putInt(TLS_KEYLOG).putInt(keys.size).put(keys)
        b.position(total - 4)
        b.putInt(total)
        return b.array()
    }

    /** Offset just after the leading SHB / IDB / DSB blocks, [NEED_MORE] or [INVALID]. */
    fun preambleEnd(buf: ByteArray, n: Int): Int {
        val bb = ByteBuffer.wrap(buf, 0, n).order(ByteOrder.LITTLE_ENDIAN)
        var pos = 0
        while (true) {
            if (n - pos < 8) return NEED_MORE
            val type = bb.getInt(pos)
            if (pos == 0) {
                if (type != SHB) return INVALID
                if (n < 12) return NEED_MORE
                if (bb.getInt(8) != 0x1A2B3C4D) return INVALID
            }
            if (type != SHB && type != IDB && type != DSB) return pos
            val total = bb.getInt(pos + 4)
            if (total < 12 || total % 4 != 0 || total > buf.size) return INVALID
            if (pos + total > n) return NEED_MORE
            pos += total
        }
    }

    /** Copy [file] to [out] with [keys] inserted after the preamble. Returns false if it was copied unchanged. */
    fun copyWithKeys(file: File, keys: ByteArray, out: OutputStream): Boolean {
        FileInputStream(file).use { inp ->
            val head = ByteArray(64 * 1024)
            var n = 0
            var end = NEED_MORE
            while (n < head.size) {
                val r = inp.read(head, n, head.size - n)
                if (r < 0) break
                n += r
                end = preambleEnd(head, n)
                if (end != NEED_MORE) break
            }
            if (end == NEED_MORE) end = n
            val ok = end >= 0
            if (ok) {
                out.write(head, 0, end)
                out.write(block(keys))
                out.write(head, end, n - end)
            } else {
                out.write(head, 0, n)
            }
            inp.copyTo(out, 65536)
            return ok
        }
    }

    /** A read-only descriptor of [file] for tshark: keys of an unfinished capture are injected through a pipe. */
    fun open(file: File): ParcelFileDescriptor {
        val keyFile = Tools.keysFile(file)
        val keys = if (keyFile.isFile && keyFile.length() > 0) runCatching { keyFile.readBytes() }.getOrNull() else null
        if (keys == null) return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
        val pipe = ParcelFileDescriptor.createPipe()
        thread(name = "keys-feed") {
            try {
                ParcelFileDescriptor.AutoCloseOutputStream(pipe[1]).use { copyWithKeys(file, keys, it) }
            } catch (_: Exception) { }
        }
        return pipe[0]
    }

    /** Make [file] self-contained: merge its key log sidecar into the pcapng and drop the sidecar. */
    fun embed(file: File): Boolean {
        val keyFile = Tools.keysFile(file)
        if (!keyFile.isFile) return false
        val keys = keyFile.readBytes()
        if (keys.isEmpty()) { keyFile.delete(); return false }
        val tmp = File(file.parentFile, file.name + ".tmp")
        return try {
            val injected = tmp.outputStream().buffered().use { copyWithKeys(file, keys, it) }
            if (injected && tmp.renameTo(file)) { keyFile.delete(); true } else { tmp.delete(); false }
        } catch (_: Exception) { tmp.delete(); false }
    }
}
