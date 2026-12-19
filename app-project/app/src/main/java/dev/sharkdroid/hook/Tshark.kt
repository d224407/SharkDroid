package dev.sharkdroid.hook

/** Rows of `-T fields` output, padded to [cols] columns. */
internal fun fieldRows(out: String, cols: Int): List<List<String>> =
    out.lineSequence().filter { it.isNotBlank() }.map { it.split('\t', limit = cols).let { f -> f + List(cols - f.size) { "" } } }.toList()

/** tshark arguments printing [fields] as tab-separated columns; repeated fields are joined with [aggregator] when [all]. */
internal fun fieldArgs(fields: List<String>, all: Boolean = false): List<String> {
    val a = arrayListOf("-T", "fields", "-E", "separator=/t", "-E", if (all) "occurrence=a" else "occurrence=f")
    if (all) { a += "-E"; a += "aggregator=$AGG" }
    for (f in fields) { a += "-e"; a += f }
    return a
}

internal const val AGG = "\u001f"

internal fun unhex(s: String): ByteArray? {
    val h = s.filter { it != ':' && it != ' ' }
    if (h.isEmpty() || h.length % 2 != 0) return null
    return ByteArray(h.length / 2) { i ->
        val hi = Character.digit(h[2 * i], 16); val lo = Character.digit(h[2 * i + 1], 16)
        if (hi < 0 || lo < 0) return null
        ((hi shl 4) or lo).toByte()
    }
}
