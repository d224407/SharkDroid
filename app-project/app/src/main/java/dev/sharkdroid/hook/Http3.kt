package dev.sharkdroid.hook

import android.content.Context
import java.io.ByteArrayOutputStream
import java.io.File

/** HTTP/3 objects: headers are paired per QUIC stream, bodies are rebuilt from tshark's "follow quic" output. */
internal object Http3 {
    private val FIELDS = listOf("frame.number", "quic.connection.number", "udp.srcport", "udp.dstport", "quic.stream.stream_id",
        "http3.frame_type", "http3.header.header.name", "http3.headers.header.value", "http3.data")

    private class Msg(val frame: Int, val srcPort: Int, val dstPort: Int) {
        var scheme = ""; var authority = ""; var path = ""
        var method = ""; var status = ""; var type = ""; var encoding = ""
    }

    private class Stream {
        var req: Msg? = null
        var resp: Msg? = null
        val dataFrom = HashSet<Int>()
    }

    fun list(ctx: Context, file: File): List<HttpObject> {
        val (_, out, _) = Dissector.runOnFile(ctx, file, listOf("-Y", "http3.frame_type") + fieldArgs(FIELDS, all = true))
        val streams = LinkedHashMap<Pair<Int, Int>, Stream>()
        for (r in fieldRows(out, FIELDS.size)) {
            val frame = r[0].toIntOrNull() ?: continue
            val conn = r[1].substringBefore(AGG).toIntOrNull() ?: continue
            val src = r[2].substringBefore(AGG).toIntOrNull() ?: continue
            val dst = r[3].substringBefore(AGG).toIntOrNull() ?: continue
            // client-initiated bidirectional streams carry the requests and responses
            val ids = r[4].split(AGG).mapNotNull { it.toIntOrNull() }.filter { it % 4 == 0 }
            val names = r[6].split(AGG)
            val values = r[7].split(AGG)
            var cur: Msg? = null
            var idx = -1
            for (i in names.indices) {
                val n = names[i]; val v = values.getOrElse(i) { "" }
                if (n == ":method" || n == ":status") {
                    idx++
                    val sid = ids.getOrNull(idx) ?: break
                    cur = Msg(frame, src, dst)
                    val s = streams.getOrPut(conn to sid) { Stream() }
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
            if (r[8].isNotEmpty()) for (id in ids) streams.getOrPut(conn to id) { Stream() }.dataFrom += src
        }
        val result = ArrayList<HttpObject>()
        for ((key, s) in streams) {
            val req = s.req; val resp = s.resp
            val port = req?.dstPort ?: resp?.srcPort ?: -1
            val url = req?.let { "${it.scheme.ifEmpty { "https" }}://${it.authority}${it.path}" } ?: ""
            if (resp != null && resp.srcPort in s.dataFrom)
                result += HttpObject("q${key.first}-${key.second}r", resp.frame, req?.method ?: "", url, resp.status, resp.type, resp.encoding,
                    tcpStream = key.first, streamId = key.second, serverPort = port, http3 = true)
            if (req != null && req.srcPort in s.dataFrom)
                result += HttpObject("q${key.first}-${key.second}q", req.frame, req.method, url, "", req.type, req.encoding,
                    tcpStream = key.first, streamId = key.second, serverPort = port, http3 = true)
        }
        return result.sortedBy { it.frame }
    }

    fun body(ctx: Context, file: File, o: HttpObject): ByteArray? {
        val args = listOf("-q", "-z", "follow,quic,raw,${o.tcpStream},${o.streamId}")
        val (_, out, _) = Dissector.runOnFile(ctx, file, args, 96 * 1024 * 1024)
        val ports = IntArray(2) { -1 }
        val raw = ByteArrayOutputStream()
        for (line in out.lineSequence()) {
            if (line.startsWith("Node ")) {
                val n = line[5] - '0'
                if (n in 0..1) ports[n] = line.substringAfterLast(':').trim().toIntOrNull() ?: -1
                continue
            }
            val hex = line.trim()
            if (hex.isEmpty() || hex.length % 2 != 0 || !hex.all { Character.digit(it, 16) >= 0 }) continue
            val node = if (line.startsWith("\t")) 1 else 0
            if ((ports[node] == o.serverPort) != o.isResponse) continue
            raw.write(unhex(hex) ?: continue)
        }
        return dataFrames(raw.toByteArray())?.takeIf { it.isNotEmpty() }
    }

    /** Payloads of the DATA frames (type 0) of an HTTP/3 stream. */
    private fun dataFrames(b: ByteArray): ByteArray? {
        val out = ByteArrayOutputStream()
        var i = 0
        fun varint(): Long {
            if (i >= b.size) return -1
            val len = 1 shl (b[i].toInt() ushr 6 and 3)
            if (i + len > b.size) return -1
            var v = (b[i].toLong() and 0x3f)
            for (k in 1 until len) v = (v shl 8) or (b[i + k].toLong() and 0xff)
            i += len
            return v
        }
        while (i < b.size) {
            val type = varint(); val len = varint()
            if (type < 0 || len < 0) break
            val end = minOf(b.size.toLong(), i + len).toInt()
            if (type == 0L) out.write(b, i, end - i)
            i = end
        }
        return out.toByteArray()
    }
}
