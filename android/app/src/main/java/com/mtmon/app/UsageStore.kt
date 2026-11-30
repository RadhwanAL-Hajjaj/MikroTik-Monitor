package com.mtmon.app

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.LocalDate

fun localDay(date: LocalDate = LocalDate.now()): String = date.toString()

/**
 * Daily download/upload totals per interface and per device, kept as JSON in the
 * app's private storage. Same layout as the desktop app's usage.json.
 */
class UsageStore(private val file: File) {
    private val lock = Any()
    private var dirty = false
    private var data: JSONObject = load()

    private fun load(): JSONObject {
        return try {
            if (file.exists()) JSONObject(file.readText()).also { it.getJSONObject("routers") }
            else JSONObject().put("version", 1).put("routers", JSONObject())
        } catch (e: Exception) {
            file.renameTo(File(file.path + ".bad"))
            JSONObject().put("version", 1).put("routers", JSONObject())
        }
    }

    private fun router(key: String): JSONObject {
        val routers = data.getJSONObject("routers")
        val r = routers.optJSONObject(key) ?: JSONObject().also { routers.put(key, it) }
        if (!r.has("since")) r.put("since", System.currentTimeMillis() / 1000.0)
        for (k in listOf("ifaces", "devices", "last")) if (!r.has(k)) r.put(k, JSONObject())
        return r
    }

    private fun bump(days: JSONObject, day: String, rx: Double, tx: Double) {
        val cur = days.optJSONArray(day) ?: JSONArray().put(0.0).put(0.0).also { days.put(day, it) }
        cur.put(0, cur.optDouble(0, 0.0) + rx)
        cur.put(1, cur.optDouble(1, 0.0) + tx)
    }

    fun addInterfaces(key: String, deltas: Map<String, Pair<Long, Long>>, day: String) = synchronized(lock) {
        val ifaces = router(key).getJSONObject("ifaces")
        for ((name, d) in deltas) {
            if (d.first == 0L && d.second == 0L) continue
            val e = ifaces.optJSONObject(name) ?: JSONObject().also { ifaces.put(name, it) }
            bump(e, day, d.first.toDouble(), d.second.toDouble())
        }
        dirty = true
    }

    fun addDevices(key: String, usage: Map<String, Triple<String, Double, Double>>, day: String) = synchronized(lock) {
        val devices = router(key).getJSONObject("devices")
        for ((devKey, u) in usage) {
            val e = devices.optJSONObject(devKey) ?: JSONObject().put("days", JSONObject()).also { devices.put(devKey, it) }
            e.put("label", u.first)
            bump(e.getJSONObject("days"), day, u.second, u.third)
        }
        dirty = true
    }

    fun setLast(key: String, counters: Map<String, Pair<Long, Long>>, bootTs: Double) = synchronized(lock) {
        val c = JSONObject()
        for ((n, v) in counters) c.put(n, JSONArray().put(v.first).put(v.second))
        router(key).put("last", JSONObject().put("counters", c).put("boot", bootTs)
            .put("ts", System.currentTimeMillis() / 1000.0))
        dirty = true
    }

    fun getLastTime(key: String): Double = synchronized(lock) { router(key).optJSONObject("last")?.optDouble("ts", 0.0) ?: 0.0 }

    fun getLast(key: String): Pair<Map<String, Pair<Long, Long>>, Double>? = synchronized(lock) {
        val last = router(key).optJSONObject("last") ?: return null
        val c = last.optJSONObject("counters") ?: return null
        val map = HashMap<String, Pair<Long, Long>>()
        for (n in c.keys()) {
            val a = c.getJSONArray(n)
            map[n] = a.optLong(0) to a.optLong(1)
        }
        map to last.optDouble("boot", 0.0)
    }

    fun getWan(key: String): String? = synchronized(lock) { router(key).optString("wan").ifEmpty { null } }

    fun setWan(key: String, name: String) = synchronized(lock) { router(key).put("wan", name); dirty = true }

    fun reset(key: String) = synchronized(lock) {
        router(key).put("since", System.currentTimeMillis() / 1000.0)
            .put("ifaces", JSONObject()).put("devices", JSONObject()).put("est", JSONArray())
        dirty = true
    }

    fun deviceToday(key: String, day: String): Map<String, Pair<Long, Long>> = synchronized(lock) {
        val out = HashMap<String, Pair<Long, Long>>()
        val devices = router(key).getJSONObject("devices")
        for (k in devices.keys()) {
            val a = devices.getJSONObject(k).optJSONObject("days")?.optJSONArray(day) ?: continue
            out[k] = a.optDouble(0).toLong() to a.optDouble(1).toLong()
        }
        out
    }

    /** Add traffic whose exact time isn't known: spread over the days it covers (marked as estimated when several). */
    fun addGap(key: String, deltas: Map<String, Pair<Long, Long>>, start: Double, end: Double) = synchronized(lock) {
        val shares = dayShares(start, end)
        val r = router(key)
        val ifaces = r.getJSONObject("ifaces")
        for ((name, d) in deltas) {
            if (d.first == 0L && d.second == 0L) continue
            val e = ifaces.optJSONObject(name) ?: JSONObject().also { ifaces.put(name, it) }
            for ((day, share) in shares) bump(e, day, d.first * share, d.second * share)
        }
        if (shares.size > 1) r.put("est", JSONArray((estDays(r) + shares.keys).sorted()))
        dirty = true
    }

    private fun estDays(r: JSONObject): Set<String> =
        r.optJSONArray("est")?.let { a -> (0 until a.length()).map { a.getString(it) }.toSet() } ?: emptySet()

    /** Daily totals of one interface, and which of those days are estimates. */
    fun history(key: String, iface: String): Pair<Map<String, Pair<Long, Long>>, Set<String>> = synchronized(lock) {
        val r = router(key)
        val days = HashMap<String, Pair<Long, Long>>()
        r.getJSONObject("ifaces").optJSONObject(iface)?.let { o ->
            for (d in o.keys()) o.getJSONArray(d).let { days[d] = it.optDouble(0).toLong() to it.optDouble(1).toLong() }
        }
        days to estDays(r).filter { it in days }.toSet()
    }

    fun summary(key: String, iface: String, today: LocalDate): JSONObject {
        val (days, est) = history(key, iface)
        val since = synchronized(lock) { router(key).optDouble("since") }
        return summarizeUsage(iface, days, est, since, today)
    }

    fun prune() = synchronized(lock) {
        val cutIface = localDay(LocalDate.now().minusDays(400))
        val cutDev = localDay(LocalDate.now().minusDays(35))
        val routers = data.getJSONObject("routers")
        for (rk in routers.keys()) {
            val r = routers.getJSONObject(rk)
            r.optJSONObject("ifaces")?.let { ifs ->
                for (n in ifs.keys()) {
                    val days = ifs.getJSONObject(n)
                    days.keys().asSequence().toList().filter { it < cutIface }.forEach { days.remove(it) }
                }
            }
            r.optJSONObject("devices")?.let { devs ->
                for (k in devs.keys().asSequence().toList()) {
                    val days = devs.getJSONObject(k).optJSONObject("days") ?: continue
                    days.keys().asSequence().toList().filter { it < cutDev }.forEach { days.remove(it) }
                    if (days.length() == 0) devs.remove(k)
                }
            }
        }
    }

    fun save(force: Boolean = false) {
        val text: String
        synchronized(lock) {
            if (!dirty && !force) return
            text = data.toString()
            dirty = false
        }
        try {
            val tmp = File(file.path + ".tmp")
            tmp.writeText(text)
            if (!tmp.renameTo(file)) {
                file.delete()
                tmp.renameTo(file)
            }
        } catch (e: Exception) {
            synchronized(lock) { dirty = true }
        }
    }
}
