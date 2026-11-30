package com.mtmon.app

import org.json.JSONArray
import org.json.JSONObject
import java.time.LocalDate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import kotlin.math.max
import kotlin.math.min

const val IFACE_PROPLIST = "/interface?.proplist=name,type,running,disabled,rx-byte,tx-byte,comment"
val IFACE_TYPES = setOf(
    "ether", "bridge", "vlan", "wlan", "wifi", "wifiwave2", "wireguard",
    "pppoe-out", "lte", "bonding", "sfp", "l2tp-out", "ovpn-out", "sstp-out",
)

/** Polls one router on a fixed interval and keeps the latest snapshot plus usage counters. */
class Collector(
    val routerUrl: String,
    @Volatile var auth: String,
    @Volatile var identity: String,
    private val board: String,
    private val usage: UsageStore,
    private val oui: Oui,
    private val monitor: Monitor,
) : Thread("collector") {

    @Volatile var snapshot: JSONObject? = null
    /** The router's own daily history, if it keeps one. */
    @Volatile var routerUsage: RouterUsage? = null
    @Volatile var error: RouterError? = null
    @Volatile var authFailed = false
    @Volatile var foreground = true
    @Volatile private var stopped = false
    val isStopped: Boolean get() = stopped
    val alertEngine = AlertEngine(this, monitor)
    val pinger = Pinger(this, monitor)
    val firstResult = CountDownLatch(1)
    private val wake = Semaphore(0)

    private var prevCounters: Map<String, Pair<Long, Long>>? = null
    private var prevTs = 0L

    val usageKey: String get() = routerUrl

    init { isDaemon = true }

    fun shutdown() { stopped = true; wake.release(); pinger.interrupt() }

    fun refreshNow() = wake.release()

    override fun run() {
        pinger.start()
        while (!stopped) {
            val started = System.nanoTime()
            if (foreground || snapshot == null) {
                try {
                    val snap = poll()
                    snapshot = snap
                    error = null
                    alertEngine.onPollOk(snap)
                } catch (e: Exception) {
                    val err = Ros.describe(e, routerUrl)
                    error = err
                    if (err.status == 401 || err.status == 403) {
                        authFailed = true
                        firstResult.countDown()
                        break
                    }
                    alertEngine.onPollFailed(err)
                }
                firstResult.countDown()
            }
            // In the background the app stops polling to save battery and data; the
            // router's own byte counters fill the gap when it comes back.
            val waitMs = if (foreground) max(1000L, POLL_MS - (System.nanoTime() - started) / 1_000_000) else 60_000L
            wake.tryAcquire(waitMs, TimeUnit.MILLISECONDS)
            wake.drainPermits()
        }
        usage.save()
    }

    private fun snapshotCounters(raw: List<JSONObject>): Map<String, Pair<Long, Long>> =
        raw.filter { it.s("name").isNotEmpty() }
            .associate { it.s("name") to (pInt(it.s("rx-byte")) to pInt(it.s("tx-byte"))) }

    private fun deltas(prev: Map<String, Pair<Long, Long>>, cur: Map<String, Pair<Long, Long>>): Map<String, Pair<Long, Long>> {
        val out = HashMap<String, Pair<Long, Long>>()
        for ((name, v) in cur) {
            val p = prev[name] ?: continue
            // A lower counter means it restarted from 0.
            out[name] = if (v.first >= p.first && v.second >= p.second) v.first - p.first to v.second - p.second else v
        }
        return out
    }

    private fun nowSec() = System.currentTimeMillis() / 1000.0

    private fun poll(): JSONObject {
        if (prevCounters == null) {
            val base = Ros.fetchMany(routerUrl, auth, mapOf("ifaces" to IFACE_PROPLIST, "res" to "/system/resource?.proplist=uptime"))
            val counters = snapshotCounters(Ros.asList(base["ifaces"]))
            prevCounters = counters
            prevTs = System.nanoTime()
            // Count traffic that happened while the app was closed. After a router restart that
            // is everything since the restart (the counters began again at 0).
            val bootTs = nowSec() - parseRosDuration(Ros.first(base["res"]).s("uptime"))
            usage.getLast(usageKey)?.let { (lastCounters, lastBoot) ->
                if (lastCounters.isNotEmpty()) {
                    val sameBoot = kotlin.math.abs(bootTs - lastBoot) < 120
                    val lastTs = usage.getLastTime(usageKey)
                    usage.addGap(usageKey, if (sameBoot) deltas(lastCounters, counters) else counters,
                        if (sameBoot) lastTs else max(bootTs, lastTs), nowSec())
                }
            }
            usage.setLast(usageKey, counters, bootTs)
            Thread.sleep(600)
        }

        val data = Ros.fetchMany(
            routerUrl, auth,
            required = mapOf(
                "ifaces" to IFACE_PROPLIST,
                "leases" to "/ip/dhcp-server/lease?.proplist=address,active-address,mac-address,host-name,comment,status,dynamic,last-seen,expires-after,disabled",
                "arp" to "/ip/arp?.proplist=address,mac-address,interface,status,dynamic,comment,disabled",
                "res" to "/system/resource?.proplist=board-name,version,uptime,cpu-load,free-memory,total-memory,architecture-name,cpu-count",
                "id" to "/system/identity?.proplist=name",
            ),
            optional = mapOf(
                "bridge" to "/interface/bridge/host?.proplist=mac-address,on-interface,vid,local",
                "kid" to "/ip/kid-control/device?.proplist=mac-address,ip-address,rate-down,rate-up,bytes-down,bytes-up,disabled",
                "queues" to "/queue/simple?.proplist=name,target,rate,bytes,disabled,max-limit",
                "blocked" to "/ip/firewall/address-list?list=${Controls.BLOCK_LIST}&.proplist=address,disabled",
                "apps" to "/ip/firewall/address-list?list=${Controls.APPS_LIST}&.proplist=address,comment,disabled",
                "vpnrules" to "/routing/rule?table=${Controls.VPN_TABLE}&.proplist=src-address,disabled",
                "vpntable" to "/routing/table?name=${Controls.VPN_TABLE}&.proplist=name",
                "vpnroutes" to "/ip/route?routing-table=${Controls.VPN_TABLE}&.proplist=dst-address,gateway,active",
                "vpnovpn" to "/interface/ovpn-client?.proplist=name,connect-to,running,disabled,comment",
                "vpnwg" to "/interface/wireguard?.proplist=name,running,disabled,comment",
                "usagerec" to RouterUsage.QUERY,
                "vpndirect" to "/routing/rule?table=main&.proplist=.id,dst-address,comment",
                "vpnall" to "/ip/route?dst-address=0.0.0.0/1&routing-table=main&.proplist=gateway,active",
                "fasttrack" to "/ip/firewall/filter?action=fasttrack-connection&.proplist=disabled",
                "conns" to "/ip/firewall/connection?.proplist=src-address,dst-address,orig-rate,repl-rate,orig-bytes,repl-bytes,orig-fasttrack-bytes,repl-fasttrack-bytes",
            ) + WAN_QUERIES,
        )
        val now = System.nanoTime()
        val dt = max(0.1, (now - prevTs) / 1e9)
        val raw = Ros.asList(data["ifaces"])
        val counters = snapshotCounters(raw)
        val prev = prevCounters ?: emptyMap()

        val interfaces = JSONArray()
        for (item in raw) {
            val name = item.s("name")
            val type = item.s("type").lowercase()
            if (name.isEmpty() || item.s("disabled") == "true" || type !in IFACE_TYPES) continue
            val cur = counters[name] ?: continue
            val p = prev[name]
            val rxBps = if (p != null && cur.first >= p.first) ((cur.first - p.first) * 8 / dt).toLong() else 0L
            val txBps = if (p != null && cur.second >= p.second) ((cur.second - p.second) * 8 / dt).toLong() else 0L
            interfaces.put(JSONObject().put("name", name).put("type", type)
                .put("running", item.s("running") == "true").put("comment", item.s("comment"))
                .put("rx_bps", rxBps).put("tx_bps", txBps))
        }

        val day = localDay()
        if (dt > 900) usage.addGap(usageKey, deltas(prev, counters), nowSec() - dt, nowSec()) // the app was in the background
        else usage.addInterfaces(usageKey, deltas(prev, counters), day)
        val info = Ros.first(data["res"])
        routerUsage = RouterUsage.parse(Ros.first(data["usagerec"]), counters, parseRosDuration(info.s("uptime")))
        usage.setLast(usageKey, counters, nowSec() - parseRosDuration(info.s("uptime")))
        prevCounters = counters
        prevTs = now

        val snap = buildSnapshot(data, interfaces)
        snap.put("wan", buildWan(data, interfaces, pickWan(interfaces, usage.getWan(usageKey))))

        // Per-device data used: integrate live speed over the poll interval (long gaps capped).
        val integ = min(dt, POLL_MS * 3 / 1000.0)
        val devUsage = HashMap<String, Triple<String, Double, Double>>()
        val devices = snap.getJSONArray("devices")
        for (i in 0 until devices.length()) {
            val d = devices.getJSONObject(i)
            val rx = d.getLong("rx_bps"); val tx = d.getLong("tx_bps")
            if (rx > 0 || tx > 0) {
                devUsage[d.getString("key")] = Triple(d.s("name").ifEmpty { d.s("ip") }, rx * integ / 8, tx * integ / 8)
            }
        }
        if (devUsage.isNotEmpty()) usage.addDevices(usageKey, devUsage, day)
        return snap
    }

    private class Stat { var rxBps = 0L; var txBps = 0L }

    private class Dev(val mac: String) {
        val ips = ArrayList<String>()
        var hostname = ""; var comment = ""; var port = ""; var vid = ""
        var type = "Static"; var status = "Idle"; var lastSeen = ""
    }

    private fun buildSnapshot(data: Map<String, Any?>, interfaces: JSONArray): JSONObject {
        val portByMac = HashMap<String, Pair<String, String>>()
        for (h in Ros.asList(data["bridge"])) {
            if (h.s("local") == "true") continue
            val mac = h.s("mac-address").uppercase()
            if (mac.isNotEmpty()) portByMac[mac] = h.s("on-interface") to h.s("vid")
        }

        val devices = LinkedHashMap<String, Dev>()
        val knownIps = HashSet<String>()
        fun getOrCreate(mac: String, ip: String): Dev {
            val key = mac.ifEmpty { "IP:$ip" }
            val dev = devices.getOrPut(key) { Dev(mac.ifEmpty { "—" }) }
            if (ip.isNotEmpty()) {
                knownIps.add(ip)
                if (ip !in dev.ips) dev.ips.add(ip)
            }
            return dev
        }

        for (lease in Ros.asList(data["leases"])) {
            if (lease.s("disabled") == "true") continue
            val dev = getOrCreate(lease.s("mac-address").uppercase(), lease.s("active-address").ifEmpty { lease.s("address") })
            if (lease.s("host-name").isNotEmpty()) dev.hostname = lease.s("host-name")
            if (lease.s("comment").isNotEmpty()) dev.comment = lease.s("comment")
            dev.type = if (lease.s("dynamic") == "true") "DHCP" else "Static DHCP"
            dev.lastSeen = lease.s("last-seen").ifEmpty { lease.s("expires-after") }
            if (lease.s("status") == "bound") dev.status = "Online"
        }
        for (arp in Ros.asList(data["arp"])) {
            if (arp.s("disabled") == "true") continue
            val mac = arp.s("mac-address").uppercase()
            val ip = arp.s("address")
            if (mac.isEmpty() && ip.isEmpty()) continue
            val dev = getOrCreate(mac, ip)
            if (dev.comment.isEmpty() && arp.s("comment").isNotEmpty()) dev.comment = arp.s("comment")
            if (dev.port.isEmpty() && arp.s("interface").isNotEmpty()) dev.port = arp.s("interface")
            when (arp.s("status").lowercase()) {
                "reachable", "complete", "delay", "probe" -> dev.status = "Online"
                "stale" -> if (dev.status != "Online") dev.status = "Stale"
            }
        }

        // Limits and blocks managed by this app
        val limits = HashMap<String, Pair<Long, Long>>() // ip -> (down, up)
        for (q in Ros.asList(data["queues"])) {
            if (!q.s("name").startsWith(Controls.QUEUE_PREFIX) || q.s("disabled") == "true") continue
            val (up, down) = pairSlash(q.s("max-limit"))
            val ip = q.s("target").split(",")[0].trim().removeSuffix("/32")
            if (ip.isNotEmpty() && (up > 0 || down > 0)) limits[ip] = down to up
        }
        val blocked = Ros.asList(data["blocked"]).filter { it.s("disabled") != "true" }.map { it.s("address") }.toSet()
        val appsByIp = Ros.asList(data["apps"]).filter { it.s("disabled") != "true" }
            .associate { it.s("address") to Controls.appsFromComment(it.s("comment")) }
        val vpnIps = Ros.asList(data["vpnrules"]).filter { it.s("disabled") != "true" && it.s("src-address").isNotEmpty() }
            .map { it.s("src-address").removeSuffix("/32") }.toSet()

        val (byMac, byIp, source) = perDeviceTraffic(data, knownIps)

        val result = JSONArray()
        for ((key, dev) in devices) {
            portByMac[key]?.let { (port, vid) ->
                if (port.isNotEmpty()) dev.port = port
                dev.vid = vid
                dev.status = "Online"
            }
            var rxBps = 0L; var txBps = 0L
            val m = byMac[dev.mac]
            if (m != null) { rxBps = m.rxBps; txBps = m.txBps } else {
                for (ip in dev.ips) byIp[ip]?.let { rxBps += it.rxBps; txBps += it.txBps }
            }
            if (rxBps + txBps > 0) dev.status = "Online"
            val isBlocked = dev.ips.any { it in blocked }
            var name = dev.hostname.ifEmpty { dev.comment }
            if (dev.hostname.isNotEmpty() && dev.comment.isNotEmpty() && dev.hostname != dev.comment) name = "${dev.hostname} (${dev.comment})"
            val portLabel = when {
                dev.port.isNotEmpty() && dev.vid.isNotEmpty() -> "${dev.port} · VLAN ${dev.vid}"
                dev.port.isNotEmpty() -> dev.port
                else -> "—"
            }
            val limit = dev.ips.firstNotNullOfOrNull { limits[it] }
            result.put(JSONObject()
                .put("key", key)
                .put("status", if (isBlocked) "Blocked" else dev.status)
                .put("name", name)
                .put("ip", if (dev.ips.isEmpty()) "—" else dev.ips.joinToString(", "))
                .put("primary_ip", dev.ips.firstOrNull() ?: "")
                .put("mac", dev.mac)
                .put("vendor", oui.lookup(dev.mac))
                .put("port", portLabel)
                .put("raw_port", dev.port)
                .put("type", dev.type)
                .put("last_seen", dev.lastSeen.ifEmpty { "—" })
                .put("rx_bps", rxBps).put("tx_bps", txBps)
                .put("blocked", isBlocked)
                .put("vpn", dev.ips.any { it in vpnIps })
                .put("apps", JSONArray(dev.ips.firstNotNullOfOrNull { appsByIp[it] } ?: emptyList<String>()))
                .put("limit", if (limit != null) JSONObject().put("down", limit.first).put("up", limit.second) else JSONObject.NULL))
        }

        val info = Ros.first(data["res"])
        val idInfo = Ros.first(data["id"])
        val total = pInt(info.s("total-memory")); val free = pInt(info.s("free-memory"))
        if (idInfo.s("name").isNotEmpty()) identity = idInfo.s("name")
        val fasttrack = Ros.asList(data["fasttrack"]).any { it.s("disabled") != "true" }
        return JSONObject()
            .put("router", JSONObject()
                .put("identity", identity.ifEmpty { "MikroTik" })
                .put("board", info.s("board-name").ifEmpty { board })
                .put("version", info.s("version"))
                .put("uptime", info.s("uptime"))
                .put("cpu", pInt(info.s("cpu-load")))
                .put("cpu_count", pInt(info.s("cpu-count")))
                .put("arch", info.s("architecture-name"))
                .put("mem_pct", if (total > 0) Math.round((total - free) * 100.0 / total) else 0L)
                .put("mem_total", total).put("mem_used", max(0L, total - free))
                .put("url", routerUrl)
                .put("traffic_source", source)
                .put("fasttrack", fasttrack)
                .put("vpn", vpnStatus(data)))
            .put("interfaces", interfaces)
            .put("devices", result)
            .put("generated_at", nowSec())
    }

    /** Tunnel status for the dashboard: the interface the vpn table's default route uses. */
    private fun vpnStatus(data: Map<String, Any?>): JSONObject {
        val hasTable = Ros.asList(data["vpntable"]).isNotEmpty()
        val gateways = Ros.asList(data["vpnroutes"]).filter { it.s("dst-address") == "0.0.0.0/0" }.map { it.s("gateway") }
        val tunnels = Ros.asList(data["vpnovpn"]).map { "OpenVPN" to it } + Ros.asList(data["vpnwg"]).map { "WireGuard" to it }
        val hit = gateways.firstNotNullOfOrNull { g -> tunnels.firstOrNull { it.second.s("name") == g } }
        val t = hit?.second
        return JSONObject()
            .put("direct", JSONArray(Ros.asList(data["vpndirect"]).filter { Controls.isVpnDirect(it.s("comment")) }.map {
                JSONObject().put("id", it.s(".id")).put("dst", it.s("dst-address")).put("name", it.s("comment").substringAfter("vpn-direct "))
            }))
            // 0.0.0.0/1 in the main table is how a VPN server takes over all traffic
            .put("all_devices", Ros.asList(data["vpnall"]).any { it.s("active") == "true" })
            .put("available", hasTable)
            .put("table", Controls.VPN_TABLE)
            .put("name", t?.s("name") ?: gateways.firstOrNull() ?: "")
            .put("kind", hit?.first ?: "")
            .put("server", t?.s("connect-to") ?: "")
            .put("label", t?.let { it.s("comment").ifEmpty { it.s("name") } } ?: "")
            .put("running", t?.s("running") == "true")
            .put("disabled", t?.s("disabled") == "true")
    }

    /** Kid Control, then Simple Queues, then connection tracking (works with no router setup). */
    private fun perDeviceTraffic(data: Map<String, Any?>, knownIps: Set<String>): Triple<Map<String, Stat>, Map<String, Stat>, String> {
        val byMac = HashMap<String, Stat>()
        val byIp = HashMap<String, Stat>()
        val sources = ArrayList<String>()
        fun add(m: HashMap<String, Stat>, k: String, rx: Long, tx: Long) {
            if (k.isEmpty()) return
            val s = m.getOrPut(k) { Stat() }
            s.rxBps += max(0L, rx); s.txBps += max(0L, tx)
        }

        var used = false
        for (kd in Ros.asList(data["kid"])) {
            if (kd.s("disabled") == "true") continue
            val mac = kd.s("mac-address").uppercase(); val ip = kd.s("ip-address").trim()
            val down = pInt(kd.s("rate-down")); val up = pInt(kd.s("rate-up"))
            if (mac.isNotEmpty()) { add(byMac, mac, down, up); used = true }
            else if (ip.isNotEmpty()) { add(byIp, ip, down, up); used = true }
        }
        if (used) sources.add("Kid Control")

        used = false
        for (q in Ros.asList(data["queues"])) {
            if (q.s("disabled") == "true") continue
            val (upBps, downBps) = pairSlash(q.s("rate"))
            for (t in q.s("target").split(",").map { it.trim() }) {
                if (t.endsWith("/32")) {
                    val ip = t.removeSuffix("/32")
                    if (ip !in byIp) { add(byIp, ip, downBps, upBps); used = true }
                }
            }
        }
        if (used) sources.add("Simple Queues")

        val ct = HashMap<String, Stat>()
        for (c in Ros.asList(data["conns"])) {
            val src = stripPort(c.s("src-address")); val dst = stripPort(c.s("dst-address"))
            val orig = pInt(c.s("orig-rate")); val repl = pInt(c.s("repl-rate"))
            val srcLocal = src in knownIps; val dstLocal = dst in knownIps
            when {
                srcLocal && !dstLocal -> add(ct, src, repl, orig)
                dstLocal && !srcLocal -> add(ct, dst, orig, repl)
                srcLocal && dstLocal && src != dst -> { add(ct, src, repl, orig); add(ct, dst, orig, repl) }
            }
        }
        var filled = false
        for ((ip, s) in ct) if (ip !in byIp) { byIp[ip] = s; filled = true }
        if (filled || sources.isEmpty()) sources.add("Connection tracking")
        return Triple(byMac, byIp, sources.joinToString(" + "))
    }

    companion object {
        const val POLL_MS = 5000L
    }
}

fun pickWan(interfaces: JSONArray, saved: String?): String {
    val list = (0 until interfaces.length()).map { interfaces.getJSONObject(it) }
    val names = list.map { it.s("name") }
    if (saved != null && saved in names) return saved
    list.firstOrNull {
        it.s("name").lowercase().contains("wan") || it.s("comment").lowercase().let { c -> c.contains("wan") || c.contains("isp") }
    }?.let { return it.s("name") }
    list.firstOrNull { it.s("type") == "pppoe-out" || it.s("type") == "lte" }?.let { return it.s("name") }
    if ("ether1" in names) return "ether1"
    return names.firstOrNull() ?: ""
}

fun dashboardPayload(col: Collector, usage: UsageStore, monitor: Monitor): JSONObject {
    val snap = col.snapshot ?: JSONObject()
    val interfaces = snap.optJSONArray("interfaces") ?: JSONArray()
    val wan = pickWan(interfaces, usage.getWan(col.usageKey))
    val today = LocalDate.now()
    val byDev = usage.deviceToday(col.usageKey, localDay(today))
    val devicesIn = snap.optJSONArray("devices") ?: JSONArray()
    val devices = JSONArray()
    for (i in 0 until devicesIn.length()) {
        val d = JSONObject(devicesIn.getJSONObject(i).toString())
        val t = byDev[d.getString("key")] ?: (0L to 0L)
        devices.put(d.put("today_rx", t.first).put("today_tx", t.second))
    }
    val candidates = JSONArray()
    for (i in 0 until interfaces.length()) candidates.put(interfaces.getJSONObject(i).s("name"))
    val rec = col.routerUsage
    val summary = if (rec != null && rec.iface == wan) {
        val first = LocalDate.parse(rec.days.keys.minOrNull() ?: localDay(today))
        summarizeUsage(wan, rec.days, rec.est, first.atStartOfDay(java.time.ZoneId.systemDefault()).toEpochSecond().toDouble(), today)
            .put("source", "router")
    } else usage.summary(col.usageKey, wan, today)
    summary.put("recorder", rec?.iface ?: "")
    return JSONObject(snap.toString())
        .put("devices", devices)
        .put("usage", summary.put("candidates", candidates))
        .put("poll_sec", Collector.POLL_MS / 1000)
        .put("stale", col.error != null)
        .put("alerts_active", monitor.alerts.view(col.routerUrl).getJSONArray("active").length())
        .put("app_catalog", JSONArray(Controls.APP_CATALOG.map { JSONObject().put("key", it.key).put("name", it.name).put("note", it.note) }))
        .put("ping", col.pinger.view(withSamples = false))
}
