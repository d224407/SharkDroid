package dev.sharkdroid.hook

import android.content.Context
import com.github.luben.zstd.ZstdInputStream
import java.io.ByteArrayInputStream
import java.io.File
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream
import org.brotli.dec.BrotliInputStream

/** Resource extraction through tshark. tshark runs sandboxed and cannot write files, so bodies come back on stdout. */
object Resources {
    fun list(ctx: Context, file: File): List<HttpObject> =
        (Http1.list(ctx, file) + Http2.list(ctx, file) + Http3.list(ctx, file)).sortedBy { it.frame }

    /** The decoded (gzip, deflate, brotli and zstd removed) body of [o]. */
    fun body(ctx: Context, file: File, o: HttpObject): ByteArray? {
        val raw = (when { o.http3 -> Http3.body(ctx, file, o); o.http2 -> Http2.body(ctx, file, o); else -> Http1.body(ctx, file, o) }) ?: return null
        return decode(raw, o.encoding)
    }

    private fun decode(b: ByteArray, encoding: String): ByteArray {
        val steps = encoding.lowercase().split(',').map { it.trim() }.filter { it.isNotEmpty() && it != "identity" }
        var cur = b
        try {
            for (e in steps.asReversed()) cur = decodeOne(cur, e)
            if (steps.isEmpty() && cur.size > 2 && cur[0] == 0x1f.toByte() && cur[1] == 0x8b.toByte()) cur = decodeOne(cur, "gzip")
        } catch (_: Exception) { }
        return cur
    }

    private fun decodeOne(b: ByteArray, encoding: String): ByteArray = when (encoding) {
        "gzip", "x-gzip" -> GZIPInputStream(ByteArrayInputStream(b)).readBytes()
        "deflate" -> try {
            InflaterInputStream(ByteArrayInputStream(b)).readBytes()
        } catch (_: Exception) {
            InflaterInputStream(ByteArrayInputStream(b), Inflater(true)).readBytes()
        }
        "br" -> BrotliInputStream(ByteArrayInputStream(b)).readBytes()
        "zstd" -> ZstdInputStream(ByteArrayInputStream(b)).readBytes()
        else -> b
    }
}
