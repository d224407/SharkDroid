package dev.sharkdroid.hook

enum class ResourceKind { IMAGE, JSON, SCRIPT, STYLE, HTML, FONT, MEDIA, OTHER }

/** One HTTP message body found in a capture (HTTP/1.x or HTTP/2, HTTPS once the keys are available). */
data class HttpObject(
    val id: String, val frame: Int, val method: String, val url: String, val code: String,
    val type: String, val encoding: String,
    val http2: Boolean = false, val tcpStream: Int = -1, val streamId: Int = -1, val serverPort: Int = -1,
) {
    val isResponse get() = code.isNotEmpty()

    private val mime get() = type.substringBefore(';').trim().lowercase()

    private val ext: String
        get() = when (mime) {
            "text/html" -> "html"; "application/json" -> "json"; "image/png" -> "png"
            "image/jpeg" -> "jpg"; "image/gif" -> "gif"; "image/webp" -> "webp"; "image/svg+xml" -> "svg"
            "text/css" -> "css"; "text/plain" -> "txt"; "text/xml", "application/xml" -> "xml"
            "application/javascript", "text/javascript" -> "js"
            else -> "bin"
        }

    val fileName: String
        get() {
            val seg = url.substringBefore('?').substringBefore('#').trimEnd('/').substringAfterLast('/')
            val base = seg.ifEmpty { "obj$frame" }.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80)
            return if (base.contains('.')) base else "$base.$ext"
        }

    val kind: ResourceKind
        get() = when {
            mime.startsWith("image/") -> ResourceKind.IMAGE
            mime.contains("json") -> ResourceKind.JSON
            mime.contains("javascript") -> ResourceKind.SCRIPT
            mime == "text/css" -> ResourceKind.STYLE
            mime == "text/html" || mime == "application/xhtml+xml" -> ResourceKind.HTML
            mime.startsWith("font/") || mime.contains("font") -> ResourceKind.FONT
            mime.startsWith("video/") || mime.startsWith("audio/") -> ResourceKind.MEDIA
            else -> ResourceKind.OTHER
        }
}
