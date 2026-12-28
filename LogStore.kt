package com.sable.ffcapture

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class CapturedEntry(
    val timestamp: String,
    val type: String,        // REQUEST / RESPONSE
    val method: String,
    val url: String,
    val headers: List<Pair<String, String>>,
    val rawBody: ByteArray,
    val bodyPreview: String,
    val decodedJson: String?,
    val status: Int = 0
)

object LogStore {
    val entries = mutableListOf<CapturedEntry>()
    private val tsFmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
    private val lock = Any()

    fun now() = tsFmt.format(Date())

    fun add(e: CapturedEntry) {
        synchronized(lock) { entries.add(e) }
    }

    fun snapshot(): List<CapturedEntry> = synchronized(lock) { entries.toList() }

    fun writeFiles(ctx: Context, session: Int) {
        val logDir = File(ctx.filesDir, "log").apply { mkdirs() }
        val decDir = File(ctx.filesDir, "decoded").apply { mkdirs() }
        val urlDir = File(ctx.filesDir, "url").apply { mkdirs() }

        val logFile = File(logDir, "$session.txt")
        val decFile = File(decDir, "$session.txt")
        val urlFile = File(urlDir, "$session.txt")

        val logSb = StringBuilder()
        val decSb = StringBuilder()
        val urlSb = StringBuilder()

        val data = snapshot()
        for (e in data) {
            logSb.append("\n============================================================\n")
            logSb.append("[${e.timestamp}] ${e.type}\n")
            logSb.append("${e.method} ${e.url}\n")
            logSb.append("Headers:\n")
            for ((k, v) in e.headers) logSb.append("  $k: $v\n")
            logSb.append("Body:\n${e.bodyPreview}\n")
            logSb.append("============================================================\n")

            val status = if (e.decodedJson != null) "Success" else "Fail"
            urlSb.append("${e.timestamp} | ${e.type} | ${e.url} | $status\n")
            if (e.decodedJson != null) {
                decSb.append("=== [${e.timestamp}] ${e.type} ${e.method} ${e.url} ===\n")
                decSb.append(e.decodedJson).append("\n\n")
            }
        }

        logFile.writeText(logSb.toString())
        decFile.writeText(decSb.toString())
        urlFile.writeText(urlSb.toString())
    }
}