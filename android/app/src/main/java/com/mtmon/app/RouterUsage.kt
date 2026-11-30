package com.mtmon.app

import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId

/** Split a period (epoch seconds) over the local days it covers; the shares add up to 1. */
fun dayShares(start: Double, end: Double): Map<String, Double> {
    val zone = ZoneId.systemDefault()
    fun day(t: Double) = Instant.ofEpochSecond(t.toLong()).atZone(zone).toLocalDate()
    if (end - start < 1) return mapOf(localDay(day(end)) to 1.0)
    val out = LinkedHashMap<String, Double>()
    var t = start
    while (t < end) {
        val d = day(t)
        val stop = minOf(end, d.plusDays(1).atStartOfDay(zone).toEpochSecond().toDouble())
        out[localDay(d)] = (out[localDay(d)] ?: 0.0) + (stop - t) / (end - start)
        t = stop
    }
    return out
}

/** Totals for one interface: today, this month, all days, plus the last 14 days. */
fun summarizeUsage(iface: String, days: Map<String, Pair<Long, Long>>, est: Set<String>, since: Double, today: LocalDate): JSONObject {
    val todayKey = localDay(today)
    val month = days.filterKeys { it.startsWith(todayKey.substring(0, 7)) }.values
    val daily = JSONArray()
    for (back in 13 downTo 0) {
        val d = localDay(today.minusDays(back.toLong()))
        val v = days[d] ?: (0L to 0L)
        daily.put(JSONObject().put("day", d).put("rx", v.first).put("tx", v.second).put("est", d in est))
    }
    fun pair(a: Long, b: Long) = JSONArray().put(a).put(b)
    val t = days[todayKey] ?: (0L to 0L)
    return JSONObject().put("iface", iface).put("since", since)
        .put("today", pair(t.first, t.second))
        .put("month", pair(month.sumOf { it.first }, month.sumOf { it.second }))
        .put("total", pair(days.values.sumOf { it.first }, days.values.sumOf { it.second }))
        .put("daily", daily).put("source", "app")
}

/**
 * Daily usage recorded by the router itself (optional, RouterOS 7.10+); same format as the
 * desktop app. An hourly schedule runs the recorder script; the data sits on a second script
 * entry that is never run:
 *   comment  "MikroTik Monitor: usage <iface>|<day>|<rx>|<tx>|<uptime>"  counters at the last run
 *   source   ";2026-11-30 <rx> <tx>;2026-11-29 <rx> <tx>;~2026-11-29;"   bytes per day, ~ = estimated
 */
class RouterUsage(val iface: String, val days: Map<String, Pair<Long, Long>>, val est: Set<String>) {
    companion object {
        private const val SCRIPT = "mtmon-usage"
        private const val DATA = "mtmon-usage-data"
        private const val PREFIX = "MikroTik Monitor: usage "
        const val QUERY = "/system/script?name=$DATA&.proplist=.id,source,comment"
        private const val RECORDER = ":local n \"mtmon-usage-data\"; :local day [:tostr [/system clock get date]]; :if ([:len \$day] = 10 and [:tonum [:pick \$day 0 4]] > 2024) do={ :local id [/system script find name=\$n]; :local c [/system script get \$id comment]; :local src [/system script get \$id source]; :local a [:find \$c \"|\"]; :local b [:find \$c \"|\" (\$a + 1)]; :local d [:find \$c \"|\" (\$b + 1)]; :local e [:find \$c \"|\" (\$d + 1)]; :local w [:pick \$c 24 \$a]; :local key [:pick \$c (\$a + 1) \$b]; :local lrx [:tonum [:pick \$c (\$b + 1) \$d]]; :local ltx [:tonum [:pick \$c (\$d + 1) \$e]]; :local lup [:totime [:pick \$c (\$e + 1) [:len \$c]]]; :local rx [/interface get \$w rx-byte]; :local tx [/interface get \$w tx-byte]; :local up [/system resource get uptime]; :local drx (\$rx - \$lrx); :local dtx (\$tx - \$ltx); :if (\$up < \$lup or \$drx < 0 or \$dtx < 0) do={ :set drx \$rx; :set dtx \$tx; :set key \$day }; :local q (\";\" . \$key . \" \"); :local i [:find \$src \$q]; :if ([:typeof \$i] = \"num\") do={ :local s (\$i + [:len \$q]); :local m [:find \$src \" \" \$s]; :local z [:find \$src \";\" \$m]; :set drx (\$drx + [:tonum [:pick \$src \$s \$m]]); :set dtx (\$dtx + [:tonum [:pick \$src (\$m + 1) \$z]]); :set src ([:pick \$src 0 \$i] . [:pick \$src \$z [:len \$src]]) }; :if ([:len \$src] > 16000) do={ :set src ([:pick \$src 0 [:find \$src \";\" 15000]] . \";\") }; /system script set \$id source=(\$q . \$drx . \" \" . \$dtx . \$src) comment=(\"MikroTik Monitor: usage \" . \$w . \"|\" . \$day . \"|\" . \$rx . \"|\" . \$tx . \"|\" . \$up) }"
        private val DAY = Regex("(\\d{4}-\\d\\d-\\d\\d) (\\d+) (\\d+)")
        private val EST = Regex("~(\\d{4}-\\d\\d-\\d\\d)")

        /** The router's history including traffic since its last hourly run; null if it keeps none. */
        fun parse(record: JSONObject, counters: Map<String, Pair<Long, Long>>, uptime: Long): RouterUsage? {
            val comment = record.s("comment")
            if (!comment.startsWith(PREFIX)) return null
            val p = comment.removePrefix(PREFIX).split("|")
            if (p.size < 5) return null
            val n = p.size
            val iface = p.subList(0, n - 4).joinToString("|")
            val lastRx = pInt(p[n - 3]); val lastTx = pInt(p[n - 2])
            val days = HashMap<String, Pair<Long, Long>>()
            val est = HashSet<String>()
            for (raw in record.s("source").split(";")) {
                val item = raw.trim()
                DAY.matchEntire(item)?.let { days[it.groupValues[1]] = it.groupValues[2].toLong() to it.groupValues[3].toLong() }
                EST.matchEntire(item)?.let { est.add(it.groupValues[1]) }
            }
            counters[iface]?.let { cur ->
                val restarted = uptime < parseRosDuration(p[n - 1]) || cur.first < lastRx || cur.second < lastTx
                val day = if (restarted) localDay() else p[n - 4]
                val v = days[day] ?: (0L to 0L)
                days[day] = if (restarted) v.first + cur.first to v.second + cur.second
                else v.first + cur.first - lastRx to v.second + cur.second - lastTx
            }
            return RouterUsage(iface, days, est)
        }

        fun start(url: String, auth: String, iface: String, cur: Pair<Long, Long>, uptime: String,
                  days: Map<String, Pair<Long, Long>>, est: Set<String>) {
            stop(url, auth)
            val source = ";" + days.toSortedMap(reverseOrder()).entries.joinToString("") { "${it.key} ${it.value.first} ${it.value.second};" } +
                est.sortedDescending().joinToString("") { "~$it;" }
            Controls.write(url, auth, "PUT", "/system/script", JSONObject().put("name", DATA).put("policy", "read,write")
                .put("source", source).put("comment", "$PREFIX$iface|${localDay()}|${cur.first}|${cur.second}|$uptime"))
            Controls.write(url, auth, "PUT", "/system/script", JSONObject().put("name", SCRIPT).put("policy", "read,write")
                .put("source", RECORDER).put("comment", "MikroTik Monitor: usage recorder (added automatically; delete to undo)"))
            Controls.write(url, auth, "PUT", "/system/scheduler", JSONObject().put("name", SCRIPT).put("start-time", "00:00:00")
                .put("interval", "1h").put("on-event", SCRIPT).put("policy", "read,write")
                .put("comment", "MikroTik Monitor: usage schedule (added automatically; delete to undo)"))
        }

        fun stop(url: String, auth: String) {
            for ((path, name) in listOf("/system/scheduler" to SCRIPT, "/system/script" to SCRIPT, "/system/script" to DATA))
                for (r in Ros.query(url, auth, path, "name" to name, ".proplist" to ".id"))
                    Controls.write(url, auth, "POST", "$path/remove", JSONObject().put(".id", r.s(".id")))
        }
    }
}
