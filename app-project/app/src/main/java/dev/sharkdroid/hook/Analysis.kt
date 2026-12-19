package dev.sharkdroid.hook

import android.content.Context
import java.io.ByteArrayInputStream
import java.io.File
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream

private fun fieldRows(out: String, cols: Int): List<List<String>> =
    out.lineSequence().filter { it.isNotBlank() }.map { it.split('\t', limit = cols).let { f -> f + List(cols - f.size) { "" } } }.toList()

// ================================================================================ resources

/** One HTTP message body found in a capture (plain HTTP, or HTTPS once the keys are available). */
data class HttpObject(
    val frame: Int, val method: String, val url: String, val code: String,
    val type: String, val encoding: String,
) {
    val isResponse get() = code.isNotEmpty()

    val fileName: String
        get() {
            val seg = url.substringBefore('?').substringBefore('#').trimEnd('/').substringAfterLast('/')
            val base = seg.ifEmpty { "frame$frame" }.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80)
            if (base.contains('.')) return base
            val ext = when (type.substringBefore(';').trim().lowercase()) {
                "text/html" -> "html"; "application/json" -> "json"; "image/png" -> "png"
                "image/jpeg" -> "jpg"; "image/gif" -> "gif"; "image/webp" -> "webp"
                "text/css" -> "css"; "text/plain" -> "txt"; "text/xml", "application/xml" -> "xml"
                "application/javascript", "text/javascript" -> "js"
                else -> "bin"
            }
            return "$base.$ext"
        }
}

/** Resource extraction through tshark. tshark runs sandboxed and cannot write files, so bodies come back on stdout. */
object Resources {
    private val LIST_FIELDS = listOf("frame.number", "http.request.method", "http.request.full_uri", "http.response.code",
        "http.response_for.uri", "http.content_type", "http.content_encoding")

    private fun fieldArgs(fields: List<String>): List<String> {
        val a = arrayListOf("-T", "fields", "-E", "separator=/t", "-E", "occurrence=f")
        for (f in fields) { a += "-e"; a += f }
        return a
    }

    fun list(ctx: Context, file: File): List<HttpObject> {
        val (_, out, _) = Dissector.runOnFile(ctx, file, listOf("-Y", "http.file_data") + fieldArgs(LIST_FIELDS))
        return fieldRows(out, LIST_FIELDS.size).mapNotNull { r ->
            val n = r[0].toIntOrNull() ?: return@mapNotNull null
            HttpObject(n, r[1], r[2].ifEmpty { r[4] }, r[3], r[5], r[6])
        }
    }

    /** The decoded (gzip / deflate removed) body of the HTTP message in [frame]. */
    fun body(ctx: Context, file: File, frame: Int): ByteArray? {
        val args = listOf("-c", frame.toString(), "-Y", "frame.number == $frame") +
            fieldArgs(listOf("http.file_data", "http.content_encoding"))
        val (_, out, _) = Dissector.runOnFile(ctx, file, args, 48 * 1024 * 1024)
        val row = fieldRows(out, 2).firstOrNull() ?: return null
        val raw = unhex(row[0]) ?: return null
        return decode(raw, row[1])
    }

    private fun unhex(s: String): ByteArray? {
        val h = s.filter { it != ':' && it != ' ' }
        if (h.isEmpty() || h.length % 2 != 0) return null
        return ByteArray(h.length / 2) { i ->
            val hi = Character.digit(h[2 * i], 16); val lo = Character.digit(h[2 * i + 1], 16)
            if (hi < 0 || lo < 0) return null
            ((hi shl 4) or lo).toByte()
        }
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

// ================================================================================ TLS hygiene

enum class Severity { HIGH, MEDIUM, LOW }

data class HygieneFinding(val severity: Severity, val title: String, val detail: String, val cwe: String, val masvs: List<String>)

/** Transport-security checks ported from friTap's TlsHygieneAnalyzer: weak TLS versions, weak ciphers, cleartext HTTP. */
object TlsHygiene {
    private const val CWE_WEAK = "CWE-327"
    private const val CWE_STRENGTH = "CWE-326"
    private const val CWE_NO_PFS = "CWE-310"
    private const val CWE_CLEARTEXT = "CWE-319"
    private val PLAINTEXT_PORTS = setOf("80", "8080", "8000")

    private val NULL = setOf(0x0001, 0x0002, 0x002C, 0x002D, 0x002E, 0x003B, 0xC001, 0xC006, 0xC00B, 0xC010, 0xC039, 0xC03A, 0xC03B)
    private val EXPORT = setOf(0x0003, 0x0006, 0x0008, 0x000B, 0x000E, 0x0011, 0x0014, 0x0017, 0x0019, 0x0026, 0x0027, 0x0028, 0x0029, 0x002A, 0x002B)
    private val ANON = setOf(0x0017, 0x0018, 0x0019, 0x001A, 0x001B, 0x0034, 0x003A, 0x006C, 0x006D, 0x00A6, 0x00A7,
        0xC015, 0xC016, 0xC017, 0xC018, 0xC019)
    private val RC4 = setOf(0x0004, 0x0005, 0x0018, 0x0020, 0x0024, 0x008A, 0x008E, 0x0092, 0xC002, 0xC007, 0xC00C, 0xC011, 0xC016, 0xC033)
    private val DES3 = setOf(0x000A, 0x000D, 0x0010, 0x0013, 0x0016, 0x001B, 0x008B, 0x008F, 0x0093, 0xC003, 0xC008, 0xC00D, 0xC012, 0xC017, 0xC01A, 0xC01B, 0xC01C, 0xC034)
    private val DES = setOf(0x0009, 0x000C, 0x000F, 0x0012, 0x0015, 0x001A, 0x001E)
    private val STATIC_RSA = setOf(0x002F, 0x0035, 0x003C, 0x003D, 0x0041, 0x0084, 0x0096, 0x009C, 0x009D, 0x00BA, 0x00C0, 0xC09C, 0xC09D, 0xC0A0, 0xC0A1)

    private fun version(code: Int): Triple<Severity, String, String>? = when (code) {
        0x0200, 0x0300 -> Triple(Severity.HIGH, if (code == 0x0200) "SSL 2.0" else "SSL 3.0", CWE_WEAK)
        0x0301 -> Triple(Severity.MEDIUM, "TLS 1.0", CWE_STRENGTH)
        0x0302 -> Triple(Severity.MEDIUM, "TLS 1.1", CWE_STRENGTH)
        else -> null
    }

    private fun cipher(c: Int): Triple<Severity, String, String>? = when (c) {
        in NULL -> Triple(Severity.HIGH, "NULL cipher (no encryption)", CWE_WEAK)
        in EXPORT -> Triple(Severity.HIGH, "export-grade cipher", CWE_WEAK)
        in ANON -> Triple(Severity.HIGH, "anonymous (unauthenticated) cipher", CWE_WEAK)
        in RC4 -> Triple(Severity.HIGH, "RC4 cipher", CWE_WEAK)
        in DES3 -> Triple(Severity.MEDIUM, "3DES cipher (Sweet32)", CWE_WEAK)
        in DES -> Triple(Severity.HIGH, "DES cipher (56-bit)", CWE_WEAK)
        in STATIC_RSA -> Triple(Severity.LOW, "no forward secrecy (static RSA)", CWE_NO_PFS)
        else -> null
    }

    private fun hex(s: String): Int? = s.removePrefix("0x").toIntOrNull(16)

    fun analyze(ctx: Context, file: File): List<HygieneFinding> {
        val found = LinkedHashMap<String, HygieneFinding>()
        val hello = listOf("frame.number", "tcp.stream", "tls.handshake.type", "tls.handshake.version",
            "tls.handshake.extensions.supported_version", "tls.handshake.ciphersuite", "tls.handshake.extensions_server_name", "ip.dst", "ipv6.dst")
        val (_, out, _) = Dissector.runOnFile(ctx, file, listOf("-Y", "tls.handshake.type == 1 || tls.handshake.type == 2",
            "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f") + hello.flatMap { listOf("-e", it) })
        val rows = fieldRows(out, hello.size)
        val sni = HashMap<String, String>()
        for (r in rows) if (r[2] == "1" && r[6].isNotEmpty()) sni[r[1]] = r[6]
        for (r in rows) {
            if (r[2] != "2") continue
            val host = sni[r[1]] ?: r[7].ifEmpty { r[8] }.ifEmpty { "?" }
            val ver = hex(r[4]) ?: hex(r[3])
            if (ver != null) version(ver)?.let { (sev, label, cwe) ->
                found.getOrPut("v|$host|$ver") {
                    HygieneFinding(sev, "Weak TLS version: $label", "$host negotiated $label; use TLS 1.2 or newer.", cwe, listOf("MASVS-NETWORK-1"))
                }
            }
            val suite = hex(r[5])
            if (suite != null) cipher(suite)?.let { (sev, label, cwe) ->
                val code = "0x" + suite.toString(16).padStart(4, '0')
                found.getOrPut("c|$host|$suite") {
                    HygieneFinding(sev, "Weak cipher suite: $code", "$host negotiated $code ($label).", cwe, listOf("MASVS-NETWORK-1", "MASVS-CRYPTO-1"))
                }
            }
        }
        val (_, plain, _) = Dissector.runOnFile(ctx, file, listOf("-Y", "http.request && !tls", "-T", "fields", "-E", "separator=/t",
            "-E", "occurrence=f", "-e", "http.host", "-e", "tcp.dstport"))
        for (r in fieldRows(plain, 2)) {
            if (r[1] !in PLAINTEXT_PORTS) continue
            val host = r[0].ifEmpty { "?" }
            found.getOrPut("p|$host|${r[1]}") {
                HygieneFinding(Severity.MEDIUM, "Cleartext HTTP (no TLS)", "$host:${r[1]} was contacted over unencrypted HTTP.", CWE_CLEARTEXT, listOf("MASVS-NETWORK-1"))
            }
        }
        return found.values.sortedBy { it.severity.ordinal }
    }
}
