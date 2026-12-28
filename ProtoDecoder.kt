package com.sable.ffcapture

import org.json.JSONArray
import org.json.JSONObject

object ProtoDecoder {

    data class Field(val number: Int, val wire: Int, val value: Any)

    fun decode(data: ByteArray): String? {
        if (data.isEmpty()) return null
        return try {
            val fields = parseFields(data)
            if (fields.isEmpty()) return null
            val root = JSONObject()
            for (f in fields) {
                val key = "field_${f.number}"
                val existing = root.opt(key)
                when {
                    existing == null -> root.put(key, wrap(f.value))
                    else -> {
                        val arr = if (existing is JSONArray) existing
                                  else JSONArray().put(existing)
                        arr.put(wrap(f.value))
                        root.put(key, arr)
                    }
                }
            }
            root.toString(2)
        } catch (e: Exception) {
            null
        }
    }

    private fun wrap(v: Any): Any = when (v) {
        is ByteArray -> readable(v)
        else -> v
    }

    private fun parseFields(buf: ByteArray): List<Field> {
        val out = mutableListOf<Field>()
        var off = 0
        while (off < buf.size) {
            val (tag, o1) = readVarint(buf, off) ?: break
            off = o1
            val field = (tag shr 3).toInt()
            val wire = (tag and 7).toInt()
            when (wire) {
                0 -> {
                    val (v, o2) = readVarint(buf, off) ?: break
                    out.add(Field(field, wire, v)); off = o2
                }
                2 -> {
                    val (len, o2) = readVarint(buf, off) ?: break
                    off = o2
                    if (off + len > buf.size) break
                    val slice = buf.copyOfRange(off, off + len.toInt())
                    off += len.toInt()
                    out.add(Field(field, wire, slice))
                }
                5 -> { if (off + 4 > buf.size) break; off += 4 }
                1 -> { if (off + 8 > buf.size) break; off += 8 }
                else -> break
            }
        }
        return out
    }

    private fun readable(bytes: ByteArray): String {
        val utf = try {
            val s = String(bytes, Charsets.UTF_8)
            if (s.isNotEmpty() && s.all { it.code in 32..126 || it == '\n' || it == '\r' || it == '\t' }) s else null
        } catch (e: Exception) { null }
        return utf ?: bytes.joinToString("") { "%02x".format(it) }
    }

    private fun readVarint(buf: ByteArray, start: Int): Pair<Long, Int>? {
        var result = 0L; var shift = 0; var off = start
        while (off < buf.size) {
            val b = buf[off++].toInt() and 0xFF
            result = result or ((b and 0x7F).toLong() shl shift)
            if (b and 0x80 == 0) return result to off
            shift += 7
            if (shift > 63) return null
        }
        return null
    }
}
