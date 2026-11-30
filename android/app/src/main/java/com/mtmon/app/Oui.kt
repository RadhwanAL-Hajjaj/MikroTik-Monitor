package com.mtmon.app

import android.content.Context
import org.json.JSONObject

/** Offline MAC vendor lookup from assets/oui.json (generated from the desktop app's table). */
class Oui(context: Context) {
    private val db: Map<String, String> = try {
        val o = JSONObject(context.assets.open("oui.json").bufferedReader().use { it.readText() })
        o.keys().asSequence().associateWith { o.getString(it) }
    } catch (e: Exception) {
        emptyMap()
    }

    fun lookup(mac: String): String {
        if (mac.isEmpty() || mac == "—") return "—"
        val clean = mac.filter { it.isLetterOrDigit() }.uppercase()
        if (clean.length < 6) return UNKNOWN
        db[clean.substring(0, 6)]?.let { return it }
        val first = clean.substring(0, 2).toIntOrNull(16) ?: return UNKNOWN
        return if (first and 0x02 != 0) "Private (randomized) MAC" else UNKNOWN
    }

    companion object { const val UNKNOWN = "Unknown vendor" }
}
