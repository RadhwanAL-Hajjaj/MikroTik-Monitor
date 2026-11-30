package com.mtmon.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * The app's "server": answers the same /api/... requests as the desktop app, but
 * in-process. The web UI reaches it through the MTBridge JavaScript interface.
 */
class Backend private constructor(context: Context) {
    private val usage = UsageStore(File(context.filesDir, "usage.json"))
    private val oui = Oui(context)
    private val creds = Credentials(context)
    private val discovery = Discovery(context).also { it.start() }
    private val monitor = Monitor(context)

    @Volatile private var collector: Collector? = null
    @Volatile private var write: WriteAccess? = null
    @Volatile var foreground = true
        set(value) { field = value; collector?.let { it.foreground = value; if (value) it.refreshNow() } }

    private class WriteAccess(val username: String, val auth: String, @Volatile var expiresAt: Long)

    init {
        Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "usage-saver").apply { isDaemon = true } }
            .scheduleWithFixedDelay({ usage.prune(); usage.save() }, 60, 60, TimeUnit.SECONDS)
    }

    fun saveNow() = usage.save()

    fun handle(method: String, rawPath: String, body: String): Pair<Int, JSONObject> {
        val path = rawPath.substringBefore('?')
        return try {
            val json = if (body.isBlank()) JSONObject() else try { JSONObject(body) } catch (e: Exception) { throw BadRequest("Request body is not valid JSON.") }
            when ("$method $path") {
                "GET /api/session" -> session()
                "GET /api/discover" -> 200 to discovery.snapshot()
                "POST /api/discover/probe" -> { discovery.probe(); ok() }
                "GET /api/health" -> 200 to JSONObject().put("ok", true).put("app", "MikroTik Monitor").put("version", BuildConfigVersion)
                "POST /api/login" -> login(json)
                "POST /api/logout" -> logout()
                "GET /api/devices" -> devices()
                "POST /api/usage/wan" -> usageWan(json)
                "POST /api/usage/reset" -> usageReset()
                "POST /api/usage/router" -> usageRouter(json)
                "POST /api/vpn/direct" -> vpnDirect(json)
                "POST /api/control/unlock" -> unlock(json)
                "POST /api/control/lock" -> { write = null; 200 to JSONObject().put("ok", true).put("control", controlState()) }
                "POST /api/control/device" -> controlDevice(json)
                "GET /api/alerts" -> alertsView()
                "POST /api/alerts/ack" -> { requireCollector(); monitor.alerts.ack(json.s("id")); ok() }
                "POST /api/alerts/clear" -> { requireCollector(); monitor.alerts.clearHistory(); ok() }
                "POST /api/monitor/settings" -> monitorSettings(json)
                "POST /api/monitor/channel" -> channelSave(json)
                "POST /api/monitor/channel/delete" -> channelDelete(json)
                "POST /api/monitor/channel/test" -> channelTest(json)
                "GET /api/wan" -> { val c = requireCollector(); 200 to JSONObject().put("wan", c.snapshot?.opt("wan") ?: JSONObject.NULL).put("ping", c.pinger.view()).put("settings", monitor.settingsView()) }
                "GET /api/logs" -> routerCall { fetchLogs(requireCollector()) }
                "GET /api/firewall" -> routerCall { fetchFirewall(requireCollector()) }
                "GET /api/isp" -> 200 to Isp.info(requireCollector(), rawPath.substringAfter('?', "").contains("force=1"))
                "POST /api/tools/ping", "POST /api/tools/traceroute" -> tool(path, json)
                else -> 404 to err("Not found.")
            }
        } catch (e: BadRequest) {
            e.status to err(e.message ?: "Bad request.")
        } catch (e: RouterError) {
            e.status to err(e.message ?: "Router error.")
        }
    }

    private fun ok() = 200 to JSONObject().put("ok", true)
    private fun err(msg: String) = JSONObject().put("error", msg)

    // ---------------------------------------------------------------- sign-in
    private fun session(): Pair<Int, JSONObject> {
        val col = collector
        if (col != null && !col.authFailed) {
            return 200 to JSONObject().put("authenticated", true).put("router_url", col.routerUrl)
        }
        val payload = JSONObject().put("authenticated", false).put("app_mode", true)
        val saved = creds.load()
        if (saved != null) {
            payload.put("saved", JSONObject().put("protocol", saved.s("protocol")).put("host", saved.s("host"))
                .put("port", saved.optInt("port")).put("username", saved.s("username")))
            try {
                val meta = signIn(saved.s("protocol"), saved.s("host"), saved.optInt("port"), saved.s("username"), saved.s("password"))
                return 200 to JSONObject().put("authenticated", true).put("router", meta)
            } catch (e: RouterError) {
                payload.put("autologin_error", "Automatic sign-in failed. ${e.message}")
            }
        }
        return 200 to payload
    }

    private fun normalizeHost(raw: String): String? {
        var host = raw.trim()
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length - 1)
        val ipv4 = Regex("^(25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}$")
        if (ipv4.matches(host)) return host
        if (host.contains(':') && Regex("^[0-9A-Fa-f:.]+$").matches(host)) {
            return try { "[" + InetAddress.getByName(host).hostAddress + "]" } catch (e: Exception) { null }
        }
        val name = Regex("^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
        return if (name.matches(host)) host else null
    }

    private fun signIn(proto: String, rawHost: String, port: Int, username: String, password: String): JSONObject {
        if (proto != "http" && proto != "https") throw RouterError("Protocol must be HTTP or HTTPS.", 400)
        val host = normalizeHost(rawHost) ?: throw RouterError("Enter a valid router IP address or host name.", 400)
        if (port !in 1..65535) throw RouterError("Port must be between 1 and 65535.", 400)
        if (username.isEmpty()) throw RouterError("Enter the router username.", 400)
        val url = "$proto://$host:$port"
        val auth = Ros.basicAuth(username, password)
        val data = try {
            Ros.fetchMany(url, auth, mapOf(
                "res" to "/system/resource?.proplist=board-name,version,uptime",
                "id" to "/system/identity?.proplist=name",
            ))
        } catch (e: Exception) {
            throw Ros.describe(e, url)
        }
        val res = Ros.first(data["res"]); val id = Ros.first(data["id"])
        val meta = JSONObject().put("board", res.s("board-name").ifEmpty { "MikroTik" })
            .put("version", res.s("version")).put("identity", id.s("name").ifEmpty { "MikroTik" })

        val existing = collector
        if (existing != null && existing.routerUrl == url && existing.isAlive && !existing.authFailed) {
            existing.auth = auth
        } else {
            existing?.shutdown()
            write = null
            collector = Collector(url, auth, meta.s("identity"), meta.s("board"), usage, oui, monitor).also {
                it.foreground = foreground
                it.start()
            }
        }
        return meta
    }

    private fun login(b: JSONObject): Pair<Int, JSONObject> {
        val proto = b.s("protocol").ifEmpty { "https" }.lowercase()
        val port = b.optString("port").trim().toIntOrNull() ?: (if (proto == "https") 443 else 80)
        val username = b.s("username").trim()
        val password = b.s("password")
        val meta = signIn(proto, b.s("host"), port, username, password)
        if (b.optBoolean("remember")) {
            creds.save(JSONObject().put("protocol", proto).put("host", b.s("host").trim()).put("port", port)
                .put("username", username).put("password", password))
        } else {
            creds.forget()
        }
        return 200 to JSONObject().put("ok", true).put("router", meta)
    }

    private fun logout(): Pair<Int, JSONObject> {
        collector?.shutdown()
        collector = null
        write = null
        creds.forget() // disconnecting means "don't sign me in automatically"
        usage.save(force = true)
        return ok()
    }

    // ---------------------------------------------------------------- dashboard
    private fun requireCollector(): Collector =
        collector?.takeIf { !it.authFailed } ?: throw BadRequest("Your session ended. Connect to the router again.", 401)

    private fun devices(): Pair<Int, JSONObject> {
        val col = collector ?: return 401 to err("Your session ended. Connect to the router again.")
        col.firstResult.await(14, TimeUnit.SECONDS)
        if (col.authFailed) {
            val msg = col.error?.message ?: "The router rejected the credentials."
            collector = null
            return 401 to err(msg)
        }
        if (col.snapshot == null) {
            val e = col.error ?: RouterError("Still waiting for the router's first answer.", 504)
            return e.status to err(e.message ?: "")
        }
        val payload = dashboardPayload(col, usage, monitor).put("control", controlState())
        col.error?.let { payload.put("error", it.message) }
        return 200 to payload
    }

    private fun usageWan(b: JSONObject): Pair<Int, JSONObject> {
        val col = requireCollector()
        val name = b.s("iface").trim()
        if (name.isEmpty()) throw BadRequest("Choose an interface.")
        usage.setWan(col.usageKey, name)
        return ok()
    }

    private fun usageReset(): Pair<Int, JSONObject> {
        val col = requireCollector()
        col.routerUsage?.let { rec -> // the router keeps the history, so clearing it is a change on the router
            usageChange(col) { auth -> startRecorder(col, auth, rec.iface, emptyMap(), emptySet()) }?.let { return it }
        }
        usage.reset(col.usageKey)
        usage.save(force = true)
        col.refreshNow()
        return ok()
    }

    private fun startRecorder(col: Collector, auth: String, iface: String, days: Map<String, Pair<Long, Long>>, est: Set<String>) {
        val now = Ros.fetchMany(col.routerUrl, auth, mapOf("ifaces" to IFACE_PROPLIST, "res" to "/system/resource?.proplist=uptime"))
        val row = Ros.asList(now["ifaces"]).firstOrNull { it.s("name") == iface } ?: throw RouterError("The router has no interface named $iface.", 409)
        RouterUsage.start(col.routerUrl, auth, iface, pInt(row.s("rx-byte")) to pInt(row.s("tx-byte")),
            Ros.first(now["res"]).s("uptime").ifEmpty { "00:00:00" }, days, est)
    }

    /** Turn the router's own usage recorder on or off. */
    private fun usageRouter(b: JSONObject): Pair<Int, JSONObject> {
        val col = requireCollector()
        val wan = pickWan(col.snapshot?.optJSONArray("interfaces") ?: JSONArray(), usage.getWan(col.usageKey))
        val on = b.optBoolean("on")
        val failed = if (on) {
            val (days, est) = usage.history(col.usageKey, wan)
            usageChange(col) { auth -> startRecorder(col, auth, wan, days, est) }
        } else usageChange(col) { auth -> RouterUsage.stop(col.routerUrl, auth) }
        if (failed != null) return failed
        col.refreshNow()
        val message = if (on) "The router now records daily usage of $wan." else "The router no longer records daily usage."
        return 200 to JSONObject().put("ok", true).put("message", message).put("control", controlState())
    }

    /** Add or remove a site or range that bypasses the VPN. */
    private fun vpnDirect(b: JSONObject): Pair<Int, JSONObject> {
        val col = requireCollector()
        val remove = b.s("remove")
        val target = b.s("add").trim()
        if (remove.isEmpty() && (target.isEmpty() || target.length > 200)) throw BadRequest("Enter a site, an IP address or a range.")
        val failed = usageChange(col) { auth ->
            if (remove.isNotEmpty()) Controls.removeVpnDirect(col.routerUrl, auth, remove) else Controls.addVpnDirect(col.routerUrl, auth, target)
        }
        if (failed != null) return failed
        col.refreshNow()
        val message = if (remove.isNotEmpty()) "Removed from the bypass list." else "$target now bypasses the VPN."
        return 200 to JSONObject().put("ok", true).put("message", message).put("control", controlState())
    }

    /** Runs a change with the write user; returns the error answer, or null when it worked. */
    private fun usageChange(col: Collector, change: (String) -> Unit): Pair<Int, JSONObject>? {
        val w = activeWrite() ?: return 403 to err("Device controls are locked. Unlock them with a write user.").put("locked", true)
        try {
            synchronized(col) { change(w.auth) }
        } catch (e: Exception) {
            val re = Ros.describe(e, col.routerUrl)
            return (if (re.status == 401) 409 else re.status) to err(re.message ?: "")
        }
        w.expiresAt = System.currentTimeMillis() + WRITE_TTL_MS
        return null
    }


    // ---------------------------------------------------------------- monitoring
    private fun routerCall(block: () -> JSONObject): Pair<Int, JSONObject> = try {
        200 to block()
    } catch (e: BadRequest) {
        throw e
    } catch (e: Exception) {
        val re = Ros.describe(e, collector?.routerUrl ?: "the router")
        re.status to err(re.message ?: "")
    }

    private fun alertsView(): Pair<Int, JSONObject> {
        val col = requireCollector()
        col.firstResult.await(14, TimeUnit.SECONDS)
        val v = monitor.alerts.view(col.routerUrl)
        val ifs = JSONArray()
        col.snapshot?.optJSONArray("interfaces")?.let { a ->
            for (i in 0 until a.length()) a.getJSONObject(i).let { ifs.put(JSONObject().put("name", it.s("name")).put("type", it.s("type")).put("comment", it.s("comment"))) }
        }
        return 200 to v.put("settings", monitor.settingsView()).put("interfaces", ifs).put("auto_watch_types", JSONArray(AUTO_WATCH_TYPES.sorted()))
    }

    private fun monitorSettings(b: JSONObject): Pair<Int, JSONObject> {
        requireCollector()
        val ch = JSONObject()
        if (b.has("ping_enabled")) ch.put("ping_enabled", b.optBoolean("ping_enabled"))
        if (b.has("ping_target")) {
            val t = b.s("ping_target").trim()
            if (!validTarget(t)) throw BadRequest("Enter an IP address or host name to ping, such as 1.1.1.1.")
            ch.put("ping_target", t)
        }
        for ((key, range, label) in listOf(Triple("cpu_threshold", 1..100, "CPU threshold"), Triple("loss_threshold", 1..100, "Ping loss threshold"), Triple("hold_sec", 0..3600, "Hold time"))) {
            if (!b.has(key)) continue
            val v = b.optString(key).trim().toIntOrNull() ?: throw BadRequest("$label must be a whole number.")
            if (v !in range) throw BadRequest("$label must be between ${range.first} and ${range.last}.")
            ch.put(key, v)
        }
        if (b.has("watch_ifaces")) ch.put("watch_ifaces", b.optJSONArray("watch_ifaces") ?: JSONObject.NULL)
        monitor.settings.update(ch)
        return 200 to JSONObject().put("ok", true).put("settings", monitor.settingsView())
    }

    private fun channelSave(b: JSONObject): Pair<Int, JSONObject> {
        requireCollector()
        val name = b.s("name").trim().take(60)
        val url = b.s("url").trim()
        val typesIn = b.optJSONArray("types") ?: JSONArray()
        val types = (0 until typesIn.length()).map { typesIn.getString(it) }.filter { it in ALERT_KEYS }
        if (name.isEmpty()) throw BadRequest("Give the channel a name.")
        if (types.isEmpty()) throw BadRequest("Choose at least one alert type for this channel.")
        if (url.isNotEmpty()) try { Notifier.build(url, "t", "b") } catch (e: IllegalArgumentException) { throw BadRequest(e.message ?: "Invalid channel URL.") }
        val channels = monitor.settings.channels().toMutableList()
        val existing = channels.firstOrNull { it.optString("id") == b.s("id") && b.s("id").isNotEmpty() }
        if (existing != null) {
            existing.put("name", name).put("types", JSONArray(types)).put("enabled", b.optBoolean("enabled", true))
            if (url.isNotEmpty()) existing.put("url", url)
        } else {
            if (url.isEmpty()) throw BadRequest("Enter the channel URL.")
            channels.add(JSONObject().put("id", java.lang.Long.toHexString(java.security.SecureRandom().nextLong()))
                .put("name", name).put("url", url).put("types", JSONArray(types)).put("enabled", b.optBoolean("enabled", true)))
        }
        monitor.settings.update(JSONObject().put("channels", JSONArray(channels)))
        return 200 to JSONObject().put("ok", true).put("settings", monitor.settingsView())
    }

    private fun channelDelete(b: JSONObject): Pair<Int, JSONObject> {
        requireCollector()
        val left = monitor.settings.channels().filter { it.optString("id") != b.s("id") }
        monitor.settings.update(JSONObject().put("channels", JSONArray(left)))
        return 200 to JSONObject().put("ok", true).put("settings", monitor.settingsView())
    }

    private fun channelTest(b: JSONObject): Pair<Int, JSONObject> {
        val col = requireCollector()
        var url = b.s("url").trim()
        if (url.isEmpty()) url = monitor.settings.channels().firstOrNull { it.optString("id") == b.s("id") }?.optString("url")
            ?: throw BadRequest("Enter the channel URL to test.")
        try {
            Notifier.send(url, "${col.identity.ifEmpty { "MikroTik Monitor" }}: test notification",
                "If you can read this, MikroTik Monitor alerts will reach this channel.")
        } catch (e: IllegalArgumentException) {
            throw BadRequest(e.message ?: "Invalid channel URL.")
        } catch (e: Exception) {
            val m = e.message ?: ""
            return 502 to err(if (m.startsWith("HTTP ")) "The channel answered $m. Check the token or topic in the URL." else "Couldn't reach the channel: ${m.ifEmpty { e.javaClass.simpleName }}.")
        }
        if (b.s("id").isNotEmpty()) Notifier.status[b.s("id")] = JSONObject().put("ok", true).put("at", nowSec()).put("error", "")
        return 200 to JSONObject().put("ok", true).put("message", "Test notification sent.")
    }

    private fun tool(path: String, b: JSONObject): Pair<Int, JSONObject> {
        val col = requireCollector()
        val address = b.s("address").trim()
        if (!validTarget(address)) throw BadRequest("Enter an IP address or host name, such as 1.1.1.1 or mikrotik.com.")
        return try {
            if (path.endsWith("/ping")) {
                val count = (b.optString("count").trim().toIntOrNull() ?: 4).coerceIn(1, 20)
                200 to routerPing(col.routerUrl, col.auth, address, count, "1")
            } else 200 to runTraceroute(col, address)
        } catch (e: Exception) {
            val re = toolError(e, col.routerUrl)
            re.status to err(re.message ?: "")
        }
    }

    // ---------------------------------------------------------------- device controls
    private fun activeWrite(): WriteAccess? {
        val w = write ?: return null
        if (w.expiresAt < System.currentTimeMillis()) { write = null; return null }
        return w
    }

    private fun controlState(): JSONObject {
        val w = activeWrite()
        return JSONObject().put("unlocked", w != null).put("username", w?.username ?: "")
            .put("expires_in", if (w != null) (w.expiresAt - System.currentTimeMillis()) / 1000 else 0)
    }

    private fun unlock(b: JSONObject): Pair<Int, JSONObject> {
        val col = requireCollector()
        val username = b.s("username").trim()
        if (username.isEmpty()) throw BadRequest("Enter the username of a router user that can make changes.")
        val auth = try {
            Controls.checkWriteUser(col.routerUrl, username, b.s("password"))
        } catch (e: RouterError) {
            return (if (e.status == 401) 403 else e.status) to err(e.message ?: "")
        }
        write = WriteAccess(username, auth, System.currentTimeMillis() + WRITE_TTL_MS)
        return 200 to JSONObject().put("ok", true).put("control", controlState())
    }

    private fun controlDevice(b: JSONObject): Pair<Int, JSONObject> {
        val col = requireCollector()
        val w = activeWrite() ?: return 403 to err("Device controls are locked. Unlock them with a write user.").put("locked", true)
        val devices = col.snapshot?.optJSONArray("devices") ?: throw BadRequest("No device data yet.")
        val key = b.s("key")
        val device = (0 until devices.length()).map { devices.getJSONObject(it) }.firstOrNull { it.s("key") == key }
            ?: throw BadRequest("That device is no longer in the router's device list.", 404)
        val ip = device.s("primary_ip")
        if (!Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(ip)) throw BadRequest("This device has no IPv4 address, so it can't be controlled.")
        val label = device.s("name").ifEmpty { if (device.s("mac") != "—") device.s("mac") else ip }

        fun mbps(field: String): Long {
            val raw = b.optString(field, "").trim()
            if (raw.isEmpty() || raw == "null") return 0
            val v = raw.toDoubleOrNull() ?: throw BadRequest("Speed limits must be numbers in Mbps.")
            if (v < 0 || v > Controls.MAX_LIMIT_MBPS) throw BadRequest("Speed limits must be between 0 and ${Controls.MAX_LIMIT_MBPS.toLong()} Mbps.")
            return (v * 1_000_000).toLong()
        }
        fun fmt(bps: Long): String { val m = bps / 1e6; return if (m == Math.floor(m)) m.toLong().toString() else m.toString() }

        val result: String = try {
            synchronized(col) { // changes from two windows must not interleave
            when (b.s("action")) {
                "limit" -> {
                    val down = mbps("down_mbps"); val up = mbps("up_mbps")
                    if (down == 0L && up == 0L) throw BadRequest("Enter a download or upload limit, or choose Remove limit.")
                    Controls.setLimit(col.routerUrl, w.auth, ip, label, down, up)
                    val parts = listOfNotNull(if (down > 0) "${fmt(down)} Mbps download" else null, if (up > 0) "${fmt(up)} Mbps upload" else null)
                    "Limited $label to ${parts.joinToString(" and ")}"
                }
                "unlimit" -> { Controls.setLimit(col.routerUrl, w.auth, ip, label, 0, 0); "Removed the speed limit from $label" }
                "apps" -> {
                    val arr = b.optJSONArray("apps") ?: JSONArray()
                    val apps = (0 until arr.length()).map { arr.optString(it) }
                    if (apps.any { it !in Controls.APP_KEYS }) throw BadRequest("Unknown app in the list.")
                    Controls.setApps(col.routerUrl, w.auth, ip, label, apps)
                    val names = Controls.APP_CATALOG.filter { it.key in apps }.map { it.name }
                    if (names.isEmpty()) "Removed all app blocks from $label" else "Blocked ${names.joinToString(", ")} on $label"
                }
                "vpn_on", "vpn_off" -> {
                    val on = b.s("action") == "vpn_on"
                    Controls.setVpn(col.routerUrl, w.auth, ip, label, on)
                    val via = col.snapshot?.optJSONObject("router")?.optJSONObject("vpn")?.s("label")?.ifEmpty { null } ?: "the VPN"
                    if (on) "$label now uses $via" else "$label no longer uses $via"
                }
                "block" -> { Controls.setBlocked(col.routerUrl, w.auth, ip, label, true); "Disconnected $label from the internet" }
                "unblock" -> { Controls.setBlocked(col.routerUrl, w.auth, ip, label, false); "Reconnected $label to the internet" }
                else -> throw BadRequest("Unknown action.")
            }
            }
        } catch (e: BadRequest) {
            throw e
        } catch (e: Exception) {
            val re = if (e is HttpStatusError && e.code == 404)
                RouterError("The router couldn't find something this change needs. Wait a few seconds and try again.", 409)
            else Ros.describe(e, col.routerUrl)
            if (re.status == 401) {
                write = null
                return 403 to err("The router no longer accepts the write user's password. Unlock controls again.").put("locked", true)
            }
            return re.status to err(re.message ?: "")
        }
        w.expiresAt = System.currentTimeMillis() + WRITE_TTL_MS
        col.refreshNow()
        return 200 to JSONObject().put("ok", true).put("message", "$result.").put("control", controlState())
    }

    companion object {
        const val WRITE_TTL_MS = 30 * 60 * 1000L
        const val BuildConfigVersion = "7.6.2"

        @Volatile private var instance: Backend? = null
        fun get(context: Context): Backend =
            instance ?: synchronized(this) { instance ?: Backend(context.applicationContext).also { instance = it } }
    }
}
