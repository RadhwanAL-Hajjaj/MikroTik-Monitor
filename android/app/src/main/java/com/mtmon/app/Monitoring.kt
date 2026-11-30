package com.mtmon.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.net.URLEncoder
import java.security.KeyStore
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/*
 * WAN status, ping monitor, alerts, notifications, logs, firewall and tools.
 * Alert types, hold-time behaviour and notification URL formats follow MikroDash
 * (https://github.com/SecOps-7/MikroDash, MIT License). Mirrors the desktop app.
 */

data class AlertType(val key: String, val down: String, val up: String, val label: String, val desc: String)

val ALERT_TYPES = listOf(
    AlertType("interface_down", "Interface down", "Interface up", "Interface up/down", "A watched interface lost or regained its link"),
    AlertType("ping_loss", "Ping loss", "Ping restored", "Ping loss", "Packet loss to the ping target stayed above the threshold"),
    AlertType("high_cpu", "High CPU", "CPU normal", "High CPU", "CPU load stayed above the threshold"),
    AlertType("router_offline", "Router offline", "Router online", "Router reachability", "The monitor lost or regained its connection to the router"),
)
val ALERT_KEYS = ALERT_TYPES.map { it.key }
val AUTO_WATCH_TYPES = setOf("ether", "sfp", "pppoe-out", "lte", "wireguard", "l2tp-out", "ovpn-out", "sstp-out", "bonding")
const val PING_EVERY_MS = 10_000L
const val PING_HISTORY = 360
const val NOTIFY_COOLDOWN_SEC = 300.0

fun nowSec() = System.currentTimeMillis() / 1000.0

private val HOST_RE = Regex("^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
private val IPV4_RE = Regex("^(25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}$")

fun validTarget(addr: String): Boolean {
    val a = addr.trim()
    if (IPV4_RE.matches(a)) return true
    if (a.contains(':') && Regex("^[0-9A-Fa-f:.]+$").matches(a)) {
        return try { InetAddress.getByName(a); true } catch (e: Exception) { false }
    }
    return HOST_RE.matches(a)
}

fun parseRttMs(text: String?): Double? {
    if (text.isNullOrEmpty()) return null
    var total = 0.0
    var found = false
    for (m in Regex("(\\d+(?:\\.\\d+)?)(ms|us|s)").findAll(text)) {
        found = true
        val v = m.groupValues[1].toDouble()
        total += when (m.groupValues[2]) { "s" -> v * 1000; "ms" -> v; else -> v / 1000 }
    }
    return if (found) Math.round(total * 100) / 100.0 else null
}

/** A JSON file encrypted with an AES key held in the Android Keystore (channel URLs hold secrets). */
class SecureJsonFile(private val file: File, private val alias: String) {
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        return gen.generateKey()
    }

    fun load(): JSONObject? = try {
        if (!file.exists()) null else {
            val raw = file.readBytes()
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, raw.copyOfRange(0, 12)))
            JSONObject(String(c.doFinal(raw.copyOfRange(12, raw.size)), Charsets.UTF_8))
        }
    } catch (e: Exception) { null }

    fun save(o: JSONObject) {
        try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key())
            val ct = c.doFinal(o.toString().toByteArray(Charsets.UTF_8))
            val tmp = File(file.path + ".tmp")
            tmp.writeBytes(c.iv + ct)
            if (!tmp.renameTo(file)) { file.delete(); tmp.renameTo(file) }
        } catch (_: Exception) {
        }
    }
}

/** Alert thresholds, ping target and notification channels. */
class MonitorSettings(context: Context) {
    private val store = SecureJsonFile(File(context.filesDir, "settings.dat"), "mtmon_settings")
    private var data: JSONObject = defaults()

    init {
        store.load()?.let { loaded -> for (k in loaded.keys()) if (defaults().has(k)) data.put(k, loaded.get(k)) }
    }

    private fun defaults() = JSONObject()
        .put("ping_enabled", true).put("ping_target", "1.1.1.1")
        .put("cpu_threshold", 90).put("loss_threshold", 30).put("hold_sec", 60)
        .put("watch_ifaces", JSONObject.NULL).put("channels", JSONArray())

    @Synchronized fun get(): JSONObject = JSONObject(data.toString())

    @Synchronized fun update(changes: JSONObject) {
        for (k in changes.keys()) data.put(k, changes.get(k))
        store.save(data)
    }

    fun channels(): List<JSONObject> = get().getJSONArray("channels").let { a -> (0 until a.length()).map { a.getJSONObject(it) } }
}

/** Apprise-style channel URLs, the same formats MikroDash accepts. */
object Notifier {
    val SCHEMES = linkedMapOf(
        "tgram" to "tgram://<bot_token>/<chat_id>",
        "ntfy" to "ntfy://<host>/<topic>  (ntfys:// for HTTPS, ?token= for a bearer token)",
        "discord" to "discord://<webhook_id>/<webhook_token>",
        "slack" to "slack://<token_a>/<token_b>/<token_c>",
        "gotify" to "gotify://<host>/<app_token>  (gotifys:// for HTTPS)",
        "pover" to "pover://<user_key>/<api_token>",
        "json" to "json://<host>/<path>  (jsons:// for HTTPS)",
    )
    val status = ConcurrentHashMap<String, JSONObject>()
    private val pool = Executors.newFixedThreadPool(3)

    class Req(val url: String, val headers: Map<String, String>, val body: ByteArray)

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")

    fun build(raw: String, title: String, body: String): Req {
        val url = raw.trim()
        if (!url.contains("://")) throw IllegalArgumentException("A channel URL looks like ${SCHEMES["ntfy"]}.")
        val scheme = url.substringBefore("://").lowercase()
        var rest = url.substringAfter("://")
        var query = ""
        if (rest.contains('?')) { query = rest.substringAfter('?'); rest = rest.substringBefore('?') }
        val seg = rest.split('/').filter { it.isNotEmpty() }
        val params = query.split('&').filter { it.contains('=') }.associate { it.substringBefore('=') to java.net.URLDecoder.decode(it.substringAfter('='), "UTF-8") }
        val web = if (scheme in setOf("ntfys", "gotifys", "jsons")) "https" else "http"
        val text = if (body.isEmpty()) title else "$title\n$body"
        fun need(n: Int, key: String) { if (seg.size < n) throw IllegalArgumentException("Expected ${SCHEMES[key]}") }
        val jh = mapOf("Content-Type" to "application/json")
        return when (scheme) {
            "tgram" -> { need(2, "tgram"); Req("https://api.telegram.org/bot${seg[0]}/sendMessage", jh,
                JSONObject().put("chat_id", seg[1]).put("text", text).put("disable_web_page_preview", true).toString().toByteArray()) }
            "ntfy", "ntfys" -> {
                need(2, "ntfy")
                val h = mutableMapOf("Title" to title.replace(Regex("[^\\x20-\\x7E]"), "?"), "Content-Type" to "text/plain; charset=utf-8")
                params["token"]?.let { h["Authorization"] = "Bearer $it" }
                Req("$web://${seg[0]}/${seg.drop(1).joinToString("/")}", h, body.toByteArray(Charsets.UTF_8))
            }
            "discord" -> { need(2, "discord"); Req("https://discord.com/api/webhooks/${seg[0]}/${seg[1]}", jh, JSONObject().put("content", text).toString().toByteArray()) }
            "slack" -> { need(3, "slack"); Req("https://hooks.slack.com/services/${seg[0]}/${seg[1]}/${seg[2]}", jh, JSONObject().put("text", text).toString().toByteArray()) }
            "gotify", "gotifys" -> { need(2, "gotify"); Req("$web://${seg[0]}/message?token=${enc(seg[1])}", jh,
                JSONObject().put("title", title).put("message", body).toString().toByteArray()) }
            "pover" -> { need(2, "pover"); Req("https://api.pushover.net/1/messages.json", mapOf("Content-Type" to "application/x-www-form-urlencoded"),
                "user=${enc(seg[0])}&token=${enc(seg[1])}&title=${enc(title)}&message=${enc(body)}".toByteArray()) }
            "json", "jsons" -> { need(1, "json")
                val path = "/" + seg.drop(1).joinToString("/") + (if (query.isNotEmpty()) "?$query" else "")
                Req("$web://${seg[0]}$path", jh, JSONObject().put("title", title).put("message", body).toString().toByteArray()) }
            else -> throw IllegalArgumentException("Unsupported channel type \"$scheme://\". Use one of: ${SCHEMES.keys.joinToString(", ") { "$it://" }}.")
        }
    }

    /** Uses the system's certificate checks (unlike router connections). */
    fun send(raw: String, title: String, body: String) {
        val r = build(raw, title, body)
        val conn = URL(r.url).openConnection() as HttpURLConnection
        conn.connectTimeout = 10_000; conn.readTimeout = 10_000
        conn.requestMethod = "POST"; conn.doOutput = true
        r.headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }
        try {
            conn.outputStream.use { it.write(r.body) }
            val code = conn.responseCode
            if (code >= 400) throw IOException("HTTP $code")
            (if (code >= 400) conn.errorStream else conn.inputStream)?.use { it.readBytes() }
        } finally { conn.disconnect() }
    }

    fun mask(raw: String): String {
        if (!raw.contains("://")) return "•••"
        val scheme = raw.substringBefore("://")
        val seg = raw.substringAfter("://").substringBefore('?').split('/').filter { it.isNotEmpty() }
        return if (scheme.lowercase() in setOf("ntfy", "ntfys", "gotify", "gotifys", "json", "jsons") && seg.isNotEmpty())
            "$scheme://${seg[0]}/" + seg.drop(1).joinToString("/") { "•••" }
        else "$scheme://" + seg.joinToString("/") { "•••" }
    }

    /** Never log or show the URL itself: it holds the channel's secret. */
    fun dispatch(settings: MonitorSettings, type: String, title: String, body: String) {
        for (ch in settings.channels()) {
            if (!ch.optBoolean("enabled", true)) continue
            val types = ch.optJSONArray("types")
            if (types != null && (0 until types.length()).none { types.getString(it) == type }) continue
            val id = ch.getString("id"); val url = ch.getString("url")
            pool.execute {
                status[id] = try {
                    send(url, title, body)
                    JSONObject().put("ok", true).put("at", nowSec()).put("error", "")
                } catch (e: Exception) {
                    JSONObject().put("ok", false).put("at", nowSec()).put("error", e.message ?: e.javaClass.simpleName)
                }
            }
        }
    }
}

/** Active alerts and the last 300 events, kept in alerts.json. */
class AlertStore(private val file: File) {
    private val lock = Any()
    private val active = LinkedHashMap<String, JSONObject>()
    private val history = ArrayList<JSONObject>()

    init {
        try {
            if (file.exists()) {
                val o = JSONObject(file.readText())
                o.optJSONArray("history")?.let { a -> for (i in 0 until a.length()) history.add(a.getJSONObject(i)) }
                o.optJSONArray("active")?.let { a ->
                    for (i in 0 until a.length()) {
                        val id = a.getJSONObject(i).optString("id")
                        history.firstOrNull { it.optString("id") == id }?.let { h ->
                            if (h.isNull("resolved")) h.put("resolved", nowSec()).put("resolution", "Closed when the monitor restarted")
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun save() {
        try {
            val o = JSONObject().put("active", JSONArray(active.values.toList())).put("history", JSONArray(history.takeLast(300)))
            val tmp = File(file.path + ".tmp"); tmp.writeText(o.toString())
            if (!tmp.renameTo(file)) { file.delete(); tmp.renameTo(file) }
        } catch (_: Exception) {
        }
    }

    fun open(router: String, type: String, target: String, title: String, detail: String): JSONObject? = synchronized(lock) {
        val key = "$router|$type|$target"
        if (active.containsKey(key)) return null
        val a = JSONObject().put("id", java.lang.Long.toHexString(SecureRandom().nextLong())).put("key", key)
            .put("router", router).put("type", type).put("target", target).put("title", title).put("detail", detail)
            .put("started", nowSec()).put("resolved", JSONObject.NULL).put("ack", false)
        active[key] = a; history.add(a)
        while (history.size > 300) history.removeAt(0)
        save(); a
    }

    fun close(router: String, type: String, target: String, resolution: String): JSONObject? = synchronized(lock) {
        val a = active.remove("$router|$type|$target") ?: return null
        a.put("resolved", nowSec()).put("resolution", resolution)
        save(); a
    }

    fun isOpen(router: String, type: String, target: String) = synchronized(lock) { active.containsKey("$router|$type|$target") }

    fun ack(id: String) = synchronized(lock) { active.values.firstOrNull { it.optString("id") == id }?.let { it.put("ack", true); save() } }

    fun clearHistory() = synchronized(lock) { history.retainAll { active.containsKey(it.optString("key")) }; save() }

    fun view(router: String): JSONObject = synchronized(lock) {
        val act = active.values.filter { it.optString("router") == router }.sortedByDescending { it.optDouble("started") }
        val hist = history.filter { it.optString("router") == router }.reversed().take(200)
        JSONObject().put("active", JSONArray(act.map { JSONObject(it.toString()) })).put("history", JSONArray(hist.map { JSONObject(it.toString()) }))
    }
}

/** A reading must stay at/above the threshold for the hold time to fire, and below it to recover. */
class Sustained {
    private var aboveSince: Double? = null
    private var belowSince: Double? = null
    private var fired = false

    fun observe(now: Double, value: Double, threshold: Double, hold: Double): String? {
        if (value >= threshold) {
            belowSince = null
            if (aboveSince == null) aboveSince = now
            if (!fired && now - aboveSince!! >= hold) { fired = true; return "breach" }
        } else {
            aboveSince = null
            if (belowSince == null) belowSince = now
            if (fired && now - belowSince!! >= hold) { fired = false; return "recovered" }
        }
        return null
    }
}

/** Turns each poll and ping result into alerts for one router. */
class AlertEngine(private val col: Collector, private val m: Monitor) {
    private val cpu = Sustained()
    private val loss = Sustained()
    private val seenUp = HashSet<String>()
    private val downSince = HashMap<String, Double>()
    private var failSince: Double? = null
    private val lastNotified = HashMap<String, Double>()
    private val router get() = col.routerUrl
    private val name get() = col.identity.ifEmpty { col.routerUrl }

    private fun raise(type: String, target: String, detail: String) {
        val t = ALERT_TYPES.first { it.key == type }
        m.alerts.open(router, type, target, t.down, detail) ?: return
        val k = "$type|$target"
        if (nowSec() - (lastNotified[k] ?: 0.0) >= NOTIFY_COOLDOWN_SEC) {
            lastNotified[k] = nowSec()
            Notifier.dispatch(m.settings, type, "$name: ${t.down}", detail)
        }
    }

    private fun resolve(type: String, target: String, detail: String) {
        val t = ALERT_TYPES.first { it.key == type }
        if (m.alerts.close(router, type, target, detail) != null) Notifier.dispatch(m.settings, type, "$name: ${t.up}", detail)
    }

    @Synchronized fun onPollOk(snap: JSONObject) {
        val s = m.settings.get()
        val now = nowSec()
        val hold = s.optInt("hold_sec", 60).coerceAtLeast(0).toDouble()
        if (failSince != null) { failSince = null; resolve("router_offline", "", "The monitor can reach the router again.") }

        val load = snap.getJSONObject("router").optDouble("cpu", 0.0)
        val thr = s.optInt("cpu_threshold", 90)
        when (cpu.observe(now, load, thr.toDouble(), hold)) {
            "breach" -> raise("high_cpu", "", "CPU at ${load.toInt()}% (at or above $thr% for ${hold.toInt()} s).")
            "recovered" -> resolve("high_cpu", "", "CPU back to ${load.toInt()}%.")
        }

        val watch = s.opt("watch_ifaces") as? JSONArray
        val watchSet = watch?.let { a -> (0 until a.length()).map { a.getString(it) }.toSet() }
        val ifaces = snap.getJSONArray("interfaces")
        for (i in 0 until ifaces.length()) {
            val f = ifaces.getJSONObject(i)
            val n = f.getString("name")
            val running = f.optBoolean("running")
            if (running) seenUp.add(n)
            val watched = watchSet?.contains(n) ?: (f.optString("type") in AUTO_WATCH_TYPES && n in seenUp)
            if (!watched) {
                downSince.remove(n)
                if (m.alerts.isOpen(router, "interface_down", n)) m.alerts.close(router, "interface_down", n, "No longer watched")
                continue
            }
            if (running) {
                downSince.remove(n)
                resolve("interface_down", n, "$n has its link back.")
            } else {
                val since = downSince.getOrPut(n) { now }
                if (now - since >= minOf(hold, 30.0)) {
                    val label = if (f.optString("comment").isNotEmpty()) "$n (${f.optString("comment")})" else n
                    raise("interface_down", n, "$label lost its link.")
                }
            }
        }
    }

    @Synchronized fun onPollFailed(err: RouterError) {
        val now = nowSec()
        if (failSince == null) failSince = now
        val hold = maxOf(30, m.settings.get().optInt("hold_sec", 60))
        if (now - failSince!! >= hold) {
            val at = SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date((failSince!! * 1000).toLong()))
            raise("router_offline", "", "No answer from the router since $at: ${err.message}")
        }
    }

    @Synchronized fun onPing(lossPct: Double, target: String) {
        val s = m.settings.get()
        val thr = s.optInt("loss_threshold", 30); val hold = s.optInt("hold_sec", 60).coerceAtLeast(0)
        when (loss.observe(nowSec(), lossPct, thr.toDouble(), hold.toDouble())) {
            "breach" -> raise("ping_loss", "", "${lossPct.toInt()}% packet loss to $target (at or above $thr% for $hold s).")
            "recovered" -> resolve("ping_loss", "", "Packet loss to $target back to ${lossPct.toInt()}%.")
        }
    }
}

/** Shared monitoring state for the app. */
class Monitor(context: Context) {
    val settings = MonitorSettings(context)
    val alerts = AlertStore(File(context.filesDir, "alerts.json"))

    fun settingsView(): JSONObject {
        val s = settings.get()
        val channels = JSONArray()
        for (ch in settings.channels()) {
            val st = Notifier.status[ch.getString("id")]
            val url = ch.getString("url")
            channels.put(JSONObject().put("id", ch.getString("id")).put("name", ch.optString("name"))
                .put("enabled", ch.optBoolean("enabled", true)).put("types", ch.optJSONArray("types") ?: JSONArray(ALERT_KEYS))
                .put("url_hint", Notifier.mask(url)).put("scheme", url.substringBefore("://").lowercase())
                .put("last_ok", st?.opt("ok") ?: JSONObject.NULL).put("last_at", st?.opt("at") ?: JSONObject.NULL)
                .put("last_error", st?.optString("error") ?: ""))
        }
        val types = JSONArray(ALERT_TYPES.map {
            JSONObject().put("key", it.key).put("down", it.down).put("up", it.up).put("label", it.label).put("desc", it.desc)
        })
        return JSONObject().put("ping_enabled", s.optBoolean("ping_enabled")).put("ping_target", s.optString("ping_target"))
            .put("cpu_threshold", s.optInt("cpu_threshold")).put("loss_threshold", s.optInt("loss_threshold"))
            .put("hold_sec", s.optInt("hold_sec")).put("watch_ifaces", s.opt("watch_ifaces") ?: JSONObject.NULL)
            .put("channels", channels).put("types", types).put("schemes", JSONObject(Notifier.SCHEMES as Map<*, *>))
    }
}

/** Pings the target from the router every 10 s while the app is on screen; keeps an hour of results. */
class Pinger(private val col: Collector, private val m: Monitor) : Thread("pinger") {
    private val samples = ArrayList<JSONObject>()
    @Volatile var error = ""

    init { isDaemon = true }

    override fun run() {
        while (!col.isStopped) {
            try { sleep(PING_EVERY_MS) } catch (e: InterruptedException) { break }
            val s = m.settings.get()
            if (!col.foreground || !s.optBoolean("ping_enabled") || col.authFailed) continue
            val target = s.optString("ping_target").ifEmpty { "1.1.1.1" }
            try {
                val r = routerPing(col.routerUrl, col.auth, target, 4, "1") // slower replies than the interval count as lost
                val sample = JSONObject().put("t", nowSec()).put("rtt", r.opt("avg_ms") ?: JSONObject.NULL)
                    .put("loss", r.getDouble("loss")).put("target", target)
                error = ""
                synchronized(samples) { samples.add(sample); while (samples.size > PING_HISTORY) samples.removeAt(0) }
                col.alertEngine.onPing(r.getDouble("loss"), target)
            } catch (e: Exception) {
                error = toolError(e, col.routerUrl).message ?: ""
            }
        }
    }

    fun view(withSamples: Boolean = true): JSONObject {
        val list = synchronized(samples) { samples.map { JSONObject(it.toString()) } }
        val rtts = list.mapNotNull { if (it.isNull("rtt")) null else it.getDouble("rtt") }
        val s = m.settings.get()
        val o = JSONObject().put("target", s.optString("ping_target")).put("enabled", s.optBoolean("ping_enabled"))
            .put("error", error).put("current", list.lastOrNull() ?: JSONObject.NULL)
            .put("avg_ms", if (rtts.isEmpty()) JSONObject.NULL else Math.round(rtts.average() * 10) / 10.0)
            .put("loss_avg", if (list.isEmpty()) JSONObject.NULL else Math.round(list.map { it.getDouble("loss") }.average() * 10) / 10.0)
        if (withSamples) o.put("samples", JSONArray(list))
        return o
    }
}

fun toolError(e: Throwable, url: String): RouterError {
    val err = Ros.describe(e, url)
    val detail = (e as? HttpStatusError)?.detail ?: ""
    if ("permission" in (err.message ?: "").lowercase() || "permission" in detail.lowercase() || err.status == 403) {
        return RouterError("The router user needs the \"test\" policy to run ping and traceroute. Add it to the user's group under System > Users > Groups.", 403)
    }
    return err
}

fun routerPing(url: String, auth: String, address: String, count: Int, interval: String): JSONObject {
    val rows = Ros.asList(Ros.request(url, auth, "POST", "/ping",
        JSONObject().put("address", address).put("count", count.toString()).put("interval", interval),
        ((count * interval.toDouble() + 8) * 1000).toInt()))
    var summary = JSONObject()
    val replies = JSONArray()
    for (r in rows) {
        if (r.has("sent")) summary = r
        if (r.has("seq") || r.s("status").isNotEmpty() || r.s("time").isNotEmpty()) {
            replies.put(JSONObject().put("seq", pInt(r.s("seq"))).put("host", r.s("host").ifEmpty { address })
                .put("time_ms", parseRttMs(r.s("time")) ?: JSONObject.NULL).put("ttl", r.s("ttl")).put("size", r.s("size")).put("status", r.s("status")))
        }
    }
    val sent = pInt(summary.s("sent")).takeIf { it > 0 } ?: replies.length().toLong()
    val received = if (summary.length() > 0) pInt(summary.s("received"))
                   else (0 until replies.length()).count { !replies.getJSONObject(it).isNull("time_ms") }.toLong()
    val loss = if (sent > 0) Math.round(1000.0 * (sent - received) / sent) / 10.0 else 100.0
    return JSONObject().put("address", address).put("sent", sent).put("received", received).put("loss", loss)
        .put("min_ms", parseRttMs(summary.s("min-rtt")) ?: JSONObject.NULL)
        .put("avg_ms", parseRttMs(summary.s("avg-rtt")) ?: JSONObject.NULL)
        .put("max_ms", parseRttMs(summary.s("max-rtt")) ?: JSONObject.NULL).put("replies", replies)
}

fun runTraceroute(col: Collector, address: String): JSONObject {
    val rows = Ros.asList(Ros.request(col.routerUrl, col.auth, "POST", "/tool/traceroute",
        JSONObject().put("address", address).put("count", "1").put("max-hops", "20").put("timeout", "1s"), 60_000))
    val hops = JSONArray()
    rows.forEachIndexed { i, r ->
        hops.put(JSONObject().put("hop", i + 1).put("address", r.s("address")).put("loss", r.s("loss"))
            .put("last_ms", parseRttMs(r.s("last")) ?: JSONObject.NULL).put("avg_ms", parseRttMs(r.s("avg")) ?: JSONObject.NULL)
            .put("best_ms", parseRttMs(r.s("best")) ?: JSONObject.NULL).put("worst_ms", parseRttMs(r.s("worst")) ?: JSONObject.NULL)
            .put("status", r.s("status")))
    }
    return JSONObject().put("address", address).put("hops", hops)
}

val WAN_QUERIES = mapOf(
    "routes" to "/ip/route?dst-address=0.0.0.0/0&.proplist=gateway,immediate-gw,distance,active,disabled",
    "dhcp_client" to "/ip/dhcp-client?.proplist=interface,status,address,gateway,expires-after,disabled",
    "addresses" to "/ip/address?.proplist=address,interface,disabled",
    "cloud" to "/ip/cloud?.proplist=public-address,ddns-enabled,dns-name",
    "pppoe" to "/interface/pppoe-client?.proplist=name,running,disabled,user,interface",
)

private fun isPublicIpv4(ip: String): Boolean {
    val p = ip.split('.').mapNotNull { it.toIntOrNull() }
    if (p.size != 4) return false
    return !(p[0] == 10 || p[0] == 127 || (p[0] == 172 && p[1] in 16..31) || (p[0] == 192 && p[1] == 168) ||
            (p[0] == 100 && p[1] in 64..127) || (p[0] == 169 && p[1] == 254) || p[0] >= 224 || p[0] == 0)
}

fun buildWan(data: Map<String, Any?>, interfaces: JSONArray, wan: String): JSONObject {
    val iface = (0 until interfaces.length()).map { interfaces.getJSONObject(it) }.firstOrNull { it.s("name") == wan } ?: JSONObject()
    val addrs = Ros.asList(data["addresses"]).filter { it.s("interface") == wan && it.s("disabled") != "true" }.map { it.s("address") }
    val routes = Ros.asList(data["routes"]).filter { it.s("disabled") != "true" }
    val active = routes.firstOrNull { it.s("active") == "true" } ?: routes.firstOrNull() ?: JSONObject()
    val dhcp = Ros.asList(data["dhcp_client"]).firstOrNull { it.s("interface") == wan && it.s("disabled") != "true" }
    val pppoe = Ros.asList(data["pppoe"]).firstOrNull { it.s("name") == wan }
    val cloud = Ros.first(data["cloud"])
    var publicIp = cloud.s("public-address")
    if (publicIp.isEmpty()) publicIp = addrs.map { it.substringBefore('/') }.firstOrNull { isPublicIpv4(it) } ?: ""
    return JSONObject()
        .put("iface", wan).put("running", iface.optBoolean("running")).put("comment", iface.s("comment"))
        .put("type", iface.s("type")).put("rx_bps", iface.optLong("rx_bps")).put("tx_bps", iface.optLong("tx_bps"))
        .put("addresses", JSONArray(addrs))
        .put("gateway", active.s("gateway").ifEmpty { active.s("immediate-gw") }.substringBefore('%'))
        .put("route_active", active.s("active") == "true")
        .put("public_ip", publicIp)
        .put("dns_name", if (cloud.s("ddns-enabled") == "true") cloud.s("dns-name") else "")
        .put("dhcp", dhcp?.let { JSONObject().put("status", it.s("status")).put("address", it.s("address")).put("gateway", it.s("gateway")).put("expires", it.s("expires-after")) } ?: JSONObject.NULL)
        .put("pppoe", pppoe?.let { JSONObject().put("running", it.s("running") == "true").put("user", it.s("user")) } ?: JSONObject.NULL)
}

private const val FIREWALL_PROPS = ".id,chain,action,src-address,dst-address,protocol,src-port,dst-port,in-interface," +
        "out-interface,in-interface-list,out-interface-list,connection-state,src-address-list,dst-address-list," +
        "to-addresses,to-ports,comment,disabled,dynamic,invalid,bytes,packets,log"

fun fetchLogs(col: Collector): JSONObject {
    val rows = Ros.asList(Ros.get(col.routerUrl, col.auth, "/log?.proplist=.id,time,topics,message"))
    return JSONObject().put("lines", JSONArray(rows.reversed().map {
        JSONObject().put("time", it.s("time")).put("topics", it.s("topics")).put("message", it.s("message"))
    }))
}

fun fetchFirewall(col: Collector): JSONObject {
    val data = Ros.fetchMany(col.routerUrl, col.auth,
        mapOf("filter" to "/ip/firewall/filter?.proplist=$FIREWALL_PROPS", "nat" to "/ip/firewall/nat?.proplist=$FIREWALL_PROPS"),
        mapOf("lists" to "/ip/firewall/address-list?.proplist=list,address,comment,timeout,dynamic,disabled,creation-time"))
    fun rule(r: JSONObject, n: Int) = JSONObject()
        .put("n", n).put("chain", r.s("chain")).put("action", r.s("action"))
        .put("src", r.s("src-address").ifEmpty { if (r.s("src-address-list").isNotEmpty()) "list " + r.s("src-address-list") else "" })
        .put("dst", r.s("dst-address").ifEmpty { if (r.s("dst-address-list").isNotEmpty()) "list " + r.s("dst-address-list") else "" })
        .put("protocol", r.s("protocol")).put("src_port", r.s("src-port")).put("dst_port", r.s("dst-port"))
        .put("in", r.s("in-interface").ifEmpty { r.s("in-interface-list") }).put("out", r.s("out-interface").ifEmpty { r.s("out-interface-list") })
        .put("state", r.s("connection-state"))
        .put("to", listOf(r.s("to-addresses"), r.s("to-ports")).filter { it.isNotEmpty() }.joinToString(":"))
        .put("comment", r.s("comment")).put("disabled", r.s("disabled") == "true").put("dynamic", r.s("dynamic") == "true")
        .put("invalid", r.s("invalid") == "true").put("managed", r.s("comment").startsWith(Controls.TAG + ":"))
        .put("bytes", pInt(r.s("bytes"))).put("packets", pInt(r.s("packets")))
    return JSONObject()
        .put("filter", JSONArray(Ros.asList(data["filter"]).mapIndexed { i, r -> rule(r, i) }))
        .put("nat", JSONArray(Ros.asList(data["nat"]).mapIndexed { i, r -> rule(r, i) }))
        .put("lists", JSONArray(Ros.asList(data["lists"]).map {
            JSONObject().put("list", it.s("list")).put("address", it.s("address")).put("comment", it.s("comment"))
                .put("timeout", it.s("timeout")).put("dynamic", it.s("dynamic") == "true")
                .put("disabled", it.s("disabled") == "true").put("created", it.s("creation-time"))
        }))
}

/**
 * Internet provider lookup (as in the netmon project). Plain HTTP because ip-api.com's
 * free tier has no HTTPS; asking means telling it the router's public address.
 */
object Isp {
    private const val FIELDS = "status,message,query,isp,org,as,asname,city,regionName,country,countryCode,timezone,mobile,proxy,hosting"
    private const val TTL_SEC = 6 * 3600.0
    private val cache = HashMap<String, JSONObject>()

    fun lookup(publicIp: String): JSONObject {
        val started = System.nanoTime()
        val conn = URL("http://ip-api.com/json/${URLEncoder.encode(publicIp, "UTF-8")}?fields=$FIELDS").openConnection() as HttpURLConnection
        conn.connectTimeout = 6000; conn.readTimeout = 6000
        conn.setRequestProperty("User-Agent", "MikroTik-Monitor")
        conn.setRequestProperty("Accept", "application/json")
        val data: JSONObject
        try {
            val code = conn.responseCode
            if (code >= 400) return JSONObject().put("valid", false).put("error",
                if (code == 429) "The lookup service is busy. Try again in a minute." else "The lookup service answered HTTP $code.")
            data = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
        } catch (e: org.json.JSONException) {
            return JSONObject().put("valid", false).put("error", "Could not read the lookup service's reply.")
        } catch (e: Exception) {
            return JSONObject().put("valid", false).put("error", "Could not reach the lookup service. Is the internet up?")
        } finally { conn.disconnect() }
        val rtt = (System.nanoTime() - started) / 1_000_000
        if (data.optString("status") != "success") {
            return JSONObject().put("valid", false).put("error",
                "The lookup service couldn't answer (${data.optString("message").ifEmpty { "the request was refused" }}).")
        }
        return JSONObject().put("valid", true).put("ip", data.optString("query")).put("isp", data.optString("isp"))
            .put("org", data.optString("org")).put("asn", data.optString("as")).put("as_name", data.optString("asname"))
            .put("city", data.optString("city")).put("region", data.optString("regionName"))
            .put("country", data.optString("country")).put("country_code", data.optString("countryCode"))
            .put("timezone", data.optString("timezone")).put("mobile", data.optBoolean("mobile"))
            .put("proxy", data.optBoolean("proxy")).put("hosting", data.optBoolean("hosting")).put("rtt_ms", rtt)
    }

    /** Cached lookup of the router's public address, refreshed every six hours or when it changes. */
    fun info(col: Collector, force: Boolean): JSONObject {
        val publicIp = col.snapshot?.optJSONObject("wan")?.optString("public_ip") ?: ""
        val key = "${col.routerUrl}|$publicIp"
        val cached = synchronized(cache) { cache[key]?.let { JSONObject(it.toString()) } }
        if (cached != null && !force && nowSec() - cached.getDouble("checked_at") < TTL_SEC) {
            return cached.put("checked_age_s", (nowSec() - cached.getDouble("checked_at")).toLong()).put("cached", true)
        }
        var result = lookup(publicIp).put("checked_at", nowSec()).put("source", if (publicIp.isNotEmpty()) "router" else "device")
        if (result.getBoolean("valid") || cached == null) {
            synchronized(cache) { cache[key] = JSONObject(result.toString()) }
        } else {
            result = cached.put("error", result.optString("error")) // keep the last good answer
        }
        return result.put("checked_age_s", (nowSec() - result.getDouble("checked_at")).toLong()).put("cached", false)
    }
}
