package dev.sharkdroid.hook

import android.content.Context
import java.io.ByteArrayOutputStream
import java.io.File

/** HTTP/2 objects: headers are paired per stream, bodies come from tshark's "follow http2" output. */
internal object Http2 {
    private const val HEADERS = 1
    private const val DATA = 0
    private val FIELDS = listOf("frame.number", "tcp.stream", "tcp.srcport", "tcp.dstport", "http2.streamid", "http2.type",
        "http2.header.name", "http2.header.value")
    private const val HEX_STATUS = "3a737461747573"
    private const val HEX_METHOD = "3a6d6574686f64"

    private class Msg(val frame: Int, val srcPort: Int, val dstPort: Int) {
        var method = ""; var scheme = ""; var authority = ""; var path = ""
        var status = ""; var type = ""; var encoding = ""
    }

    private class Stream {
        var req: Msg? = null
        var resp: Msg? = null
        val dataFrom = HashSet<Int>()
    }

    fun list(ctx: Context, file: File): List<HttpObject> {
        val (_, out, _) = Dissector.runOnFile(ctx, file, listOf("-Y", "http2.type == 0 || http2.type == 1") + fieldArgs(FIELDS, all = true))
        val streams = LinkedHashMap<Pair<Int, Int>, Stream>()
        for (r in fieldRows(out, FIELDS.size)) {
            val frame = r[0].toIntOrNull() ?: continue
            val tcp = r[1].substringBefore(AGG).toIntOrNull() ?: continue
            val src = r[2].substringBefore(AGG).toIntOrNull() ?: continue
            val dst = r[3].substringBefore(AGG).toIntOrNull() ?: continue
            val ids = r[4].split(AGG).map { it.toIntOrNull() ?: -1 }
            val types = r[5].split(AGG).map { it.toIntOrNull() ?: -1 }
            val hdrIds = ids.filterIndexed { i, _ -> types.getOrNull(i) == HEADERS }
            val names = r[6].split(AGG)
            val values = r[7].split(AGG)
            var cur: Msg? = null
            var idx = -1
            for (i in names.indices) {
                val n = names[i]; val v = values.getOrElse(i) { "" }
                if (n == ":method" || n == ":status") {
                    idx++
                    val sid = hdrIds.getOrNull(idx) ?: break
                    cur = Msg(frame, src, dst)
                    val s = streams.getOrPut(tcp to sid) { Stream() }
                    if (n == ":method") { cur.method = v; s.req = cur } else { cur.status = v; s.resp = cur }
                    continue
                }
                val m = cur ?: continue
                when (n) {
                    ":scheme" -> m.scheme = v
                    ":authority" -> m.authority = v
                    ":path" -> m.path = v
                    "content-type" -> m.type = v
                    "content-encoding" -> m.encoding = v
                }
            }
            for (i in ids.indices) if (types.getOrNull(i) == DATA) streams.getOrPut(tcp to ids[i]) { Stream() }.dataFrom += src
        }
        val result = ArrayList<HttpObject>()
        for ((key, s) in streams) {
            val req = s.req; val resp = s.resp
            val port = req?.dstPort ?: resp?.srcPort ?: -1
            val url = req?.let { "${it.scheme.ifEmpty { "https" }}://${it.authority}${it.path}" } ?: ""
            if (resp != null && resp.srcPort in s.dataFrom)
                result += HttpObject("s${key.first}-${key.second}r", resp.frame, req?.method ?: "", url, resp.status, resp.type, resp.encoding,
                    true, key.first, key.second, port)
            if (req != null && req.srcPort in s.dataFrom)
                result += HttpObject("s${key.first}-${key.second}q", req.frame, req.method, url, "", req.type, req.encoding,
                    true, key.first, key.second, port)
        }
        return result.sortedBy { it.frame }
    }

    fun body(ctx: Context, file: File, o: HttpObject): ByteArray? {
        val args = listOf("-q", "-z", "follow,http2,raw,${o.tcpStream},${o.streamId}")
        val (_, out, _) = Dissector.runOnFile(ctx, file, args, 96 * 1024 * 1024)
        val ports = IntArray(2) { -1 }
        val sink = ByteArrayOutputStream()
        for (raw in out.lineSequence()) {
            if (raw.startsWith("Node ")) {
                val n = raw[5] - '0'
                if (n in 0..1) ports[n] = raw.substringAfterLast(':').trim().toIntOrNull() ?: -1
                continue
            }
            val hex = raw.trim()
            if (hex.isEmpty() || hex.length % 2 != 0 || !hex.all { Character.digit(it, 16) >= 0 }) continue
            val node = if (raw.startsWith("\t")) 1 else 0
            val fromServer = ports[node] == o.serverPort
            if (fromServer != o.isResponse) continue
            if (hex.startsWith(HEX_STATUS) || hex.startsWith(HEX_METHOD)) continue
            sink.write(unhex(hex) ?: continue)
        }
        return sink.toByteArray().takeIf { it.isNotEmpty() }
    }
}
