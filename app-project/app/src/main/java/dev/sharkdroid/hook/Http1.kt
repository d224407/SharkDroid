package dev.sharkdroid.hook

import android.content.Context
import java.io.File

/** HTTP/1.x objects. */
internal object Http1 {
    private val FIELDS = listOf("frame.number", "http.request.method", "http.request.full_uri", "http.response.code",
        "http.response_for.uri", "http.content_type", "http.content_encoding")

    fun list(ctx: Context, file: File): List<HttpObject> {
        val (_, out, _) = Dissector.runOnFile(ctx, file, listOf("-Y", "http.file_data") + fieldArgs(FIELDS))
        return fieldRows(out, FIELDS.size).mapNotNull { r ->
            val n = r[0].toIntOrNull() ?: return@mapNotNull null
            HttpObject("f$n", n, r[1], r[2].ifEmpty { r[4] }, r[3], r[5], r[6])
        }
    }

    fun body(ctx: Context, file: File, o: HttpObject): ByteArray? {
        val args = listOf("-c", o.frame.toString(), "-Y", "frame.number == ${o.frame}") +
            fieldArgs(listOf("http.file_data"))
        val (_, out, _) = Dissector.runOnFile(ctx, file, args, 48 * 1024 * 1024)
        return unhex(fieldRows(out, 1).firstOrNull()?.get(0) ?: return null)
    }
}
