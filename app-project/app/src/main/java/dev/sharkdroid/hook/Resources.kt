package dev.sharkdroid.hook

import android.content.Context
import java.io.ByteArrayInputStream
import java.io.File
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream

/** Resource extraction through tshark. tshark runs sandboxed and cannot write files, so bodies come back on stdout. */
object Resources {
    fun list(ctx: Context, file: File): List<HttpObject> =
        (Http1.list(ctx, file) + Http2.list(ctx, file) + Http3.list(ctx, file)).sortedBy { it.frame }

    /** The decoded (gzip / deflate removed) body of [o]. */
    fun body(ctx: Context, file: File, o: HttpObject): ByteArray? {
        val raw = (when { o.http3 -> Http3.body(ctx, file, o); o.http2 -> Http2.body(ctx, file, o); else -> Http1.body(ctx, file, o) }) ?: return null
        return decode(raw, o.encoding)
    }

    private fun decode(b: ByteArray, encoding: String): ByteArray = try {
        when {
            b.size > 2 && b[0] == 0x1f.toByte() && b[1] == 0x8b.toByte() -> GZIPInputStream(ByteArrayInputStream(b)).readBytes()
            encoding.contains("deflate", true) -> try {
                InflaterInputStream(ByteArrayInputStream(b)).readBytes()
            } catch (_: Exception) {
                InflaterInputStream(ByteArrayInputStream(b), Inflater(true)).readBytes()
            }
            else -> b
        }
    } catch (_: Exception) { b }
}
