package com.mtmon.app

import org.json.JSONObject

/**
 * Speed limits and internet blocking. Mirrors the desktop app so both manage the
 * same router objects (queues "mtmon-<ip>", address lists, four filter rules).
 * HttpURLConnection has no PATCH, so updates use POST .../set (same effect).
 */
object Controls {
    const val TAG = "MikroTik Monitor"
    const val QUEUE_PREFIX = "mtmon-"
    const val BLOCK_LIST = "mtmon-blocked"
    const val LIMIT_LIST = "mtmon-limited"
    const val MAX_LIMIT_MBPS = 100_000.0

    const val APPS_LIST = "mtmon-apps"          // devices with at least one blocked app
    const val VPN_LIST = "mtmon-vpn"             // devices using the VPN (kept off FastTrack)
    const val VPN_TABLE = "vpn"                  // routing table whose default route is the VPN tunnel
    const val VPN_LAN_NET = "192.168.0.0/16"     // LAN traffic of VPN devices stays local
    const val APP_LIST_PREFIX = "mtmon-app-"     // devices blocking one app
    const val APP_DST_PREFIX = "mtmon-dst-"      // addresses the router learned for one app

    class AppDef(val key: String, val name: String, val domains: List<String>, val note: String = "",
                 val hosts: List<String> = domains)

    /**
     * Same catalogue as the desktop app. Blocking works through the router's DNS: a forward
     * entry per domain (and its subdomains) puts every address the router resolves for it on
     * mtmon-dst-<app>, and one firewall rule keeps blocked devices away from those addresses.
     * (TLS server-name matching failed: modern phones split their TLS hello over two packets.)
     * [hosts] are resolved ahead of time so the list isn't empty before the first lookup.
     */
    val APP_CATALOG = listOf(
        AppDef("youtube", "YouTube", listOf("youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "youtube-nocookie.com", "youtubei.googleapis.com", "youtubekids.com", "yt.be"),
            hosts = listOf("youtube.com", "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "i.ytimg.com", "youtu.be", "redirector.googlevideo.com")),
        AppDef("instagram", "Instagram", listOf("instagram.com", "cdninstagram.com", "ig.me"),
            hosts = listOf("instagram.com", "www.instagram.com", "i.instagram.com", "graph.instagram.com", "edge-chat.instagram.com", "b.i.instagram.com", "scontent.cdninstagram.com", "static.cdninstagram.com")),
        AppDef("spotify", "Spotify", listOf("spotify.com", "scdn.co", "spotifycdn.com", "spotifycdn.net", "pscdn.co", "audio-ak-spotify-com.akamaized.net", "spotify.map.fastly.net"),
            hosts = listOf("spotify.com", "open.spotify.com", "api.spotify.com", "apresolve.spotify.com", "spclient.wg.spotify.com", "accounts.spotify.com")),
        AppDef("snapchat", "Snapchat", listOf("snapchat.com", "sc-cdn.net", "sc-static.net", "snapkit.com", "snap-dev.net", "snapads.com", "feelinsonice-hrd.appspot.com"),
            hosts = listOf("snapchat.com", "app.snapchat.com", "accounts.snapchat.com", "gcp.api.snapchat.com", "aws.api.snapchat.com")),
        AppDef("tiktok", "TikTok", listOf("tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "byteoversea.com", "ibytedtos.com", "ibyteimg.com", "muscdn.com", "musical.ly", "ttwstatic.com"),
            hosts = listOf("tiktok.com", "www.tiktok.com", "m.tiktok.com", "api.tiktokv.com", "log.tiktokv.com")),
        AppDef("facebook", "Facebook", listOf("facebook.com", "fbcdn.net", "facebook.net", "fb.com", "fbsbx.com", "messenger.com"),
            "Also stops Instagram and WhatsApp pictures, which use the same servers."),
        AppDef("netflix", "Netflix", listOf("netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net")),
        AppDef("twitch", "Twitch", listOf("twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "twitchsvc.net")),
        AppDef("x", "X (Twitter)", listOf("x.com", "twitter.com", "twimg.com", "t.co")),
        AppDef("roblox", "Roblox", listOf("roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com"),
            "Stops sign-in and downloads; a game already running may keep playing until it reconnects."),
        AppDef("discord", "Discord", listOf("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media")),
        AppDef("reddit", "Reddit", listOf("reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "reddituploads.com")),
    )
    val APP_KEYS = APP_CATALOG.map { it.key }

    // Encrypted DNS would let a device skip the router's DNS, and with it the block.
    private const val DOH_LIST = APP_DST_PREFIX + "doh"
    private val DOH_DOMAINS = listOf("dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "doh.opendns.com",
        "dns.adguard-dns.com", "dns.nextdns.io", "doh.cleanbrowsing.org", "mask.icloud.com", "mask-h2.icloud.com")
    private val DOH_IPS = listOf("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
        "94.140.14.14", "94.140.15.15", "208.67.222.222", "208.67.220.220")

    // DNS of devices with blocked apps always goes to the router, even when aimed elsewhere.
    private val NAT_RULES = listOf(
        "apps-dns-udp" to mapOf("chain" to "dstnat", "action" to "redirect", "protocol" to "udp", "dst-port" to "53", "to-ports" to "53", "src-address-list" to APPS_LIST),
        "apps-dns-tcp" to mapOf("chain" to "dstnat", "action" to "redirect", "protocol" to "tcp", "dst-port" to "53", "to-ports" to "53", "src-address-list" to APPS_LIST),
        // Other VPN devices look names up through the tunnel, not with the provider's answers.
        "vpn-dns-udp" to mapOf("chain" to "dstnat", "action" to "dst-nat", "to-addresses" to "1.1.1.1", "protocol" to "udp", "dst-port" to "53", "to-ports" to "53", "src-address-list" to VPN_LIST),
        "vpn-dns-tcp" to mapOf("chain" to "dstnat", "action" to "dst-nat", "to-addresses" to "1.1.1.1", "protocol" to "tcp", "dst-port" to "53", "to-ports" to "53", "src-address-list" to VPN_LIST),
    )

    fun appsFromComment(c: String): List<String> =
        if (!c.contains("apps=")) emptyList() else c.substringAfterLast("apps=").trim().split(",").filter { it in APP_KEYS }

    // Kept at the top of /ip firewall filter in this order; app-<key> rules sit between
    // apps-quic and limit-out, so a server name is checked before an established
    // connection is accepted (and kept off FastTrack).
    private val RULES = listOf(
        "block-out" to mapOf("chain" to "forward", "action" to "drop", "src-address-list" to BLOCK_LIST),
        "block-in" to mapOf("chain" to "forward", "action" to "drop", "dst-address-list" to BLOCK_LIST),
        "apps-quic" to mapOf("chain" to "forward", "action" to "drop", "protocol" to "udp", "dst-port" to "443", "src-address-list" to APPS_LIST),
        "apps-dot-tcp" to mapOf("chain" to "forward", "action" to "drop", "protocol" to "tcp", "dst-port" to "853", "src-address-list" to APPS_LIST),
        "apps-dot-udp" to mapOf("chain" to "forward", "action" to "drop", "protocol" to "udp", "dst-port" to "853", "src-address-list" to APPS_LIST),
        "apps-doh" to mapOf("chain" to "forward", "action" to "reject", "reject-with" to "icmp-admin-prohibited", "src-address-list" to APPS_LIST, "dst-address-list" to DOH_LIST),
        // VPN providers often don't carry QUIC; refusing it at once makes apps use TCP.
        "vpn-quic" to mapOf("chain" to "forward", "action" to "reject", "reject-with" to "icmp-port-unreachable", "protocol" to "udp", "dst-port" to "443", "src-address-list" to VPN_LIST),
        "limit-out" to mapOf("chain" to "forward", "action" to "accept", "connection-state" to "established,related", "src-address-list" to LIMIT_LIST),
        "limit-in" to mapOf("chain" to "forward", "action" to "accept", "connection-state" to "established,related", "dst-address-list" to LIMIT_LIST),
        "apps-out" to mapOf("chain" to "forward", "action" to "accept", "connection-state" to "established,related", "src-address-list" to APPS_LIST),
        "apps-in" to mapOf("chain" to "forward", "action" to "accept", "connection-state" to "established,related", "dst-address-list" to APPS_LIST),
        "vpn-out" to mapOf("chain" to "forward", "action" to "accept", "connection-state" to "established,related", "src-address-list" to VPN_LIST),
        "vpn-in" to mapOf("chain" to "forward", "action" to "accept", "connection-state" to "established,related", "dst-address-list" to VPN_LIST),
    )

    private fun comment(what: String) = "$TAG: $what"

    /** Send a change; command errors become a readable RouterError. */
    fun write(url: String, auth: String, method: String, path: String, body: JSONObject? = null): Any? {
        try {
            return Ros.request(url, auth, method, path, body)
        } catch (e: HttpStatusError) {
            if (e.code == 403) throw RouterError("This router user isn't allowed to make changes. Give its group the \"write\" policy.", 403)
            if ((e.code == 400 || e.code == 500) && e.detail.isNotEmpty()) throw RouterError("The router refused the change: ${e.detail}", 409)
            if (method == "PUT" && e.code == 404 && body != null) findAdded(url, auth, path, body)?.let { return it }
            throw e
        }
    }

    private val ADDED_KEYS = listOf("comment", "list", "address", "name", "dst-address")

    /**
     * RouterOS sometimes adds an item yet answers the PUT with 404. Look for that item, so the
     * change isn't reported as failed, or added twice.
     */
    private fun findAdded(url: String, auth: String, path: String, body: JSONObject): JSONObject? {
        if (body.s("comment").isEmpty()) return null
        val rows = try {
            Ros.query(url, auth, path)
        } catch (_: Exception) {
            return null
        }
        val keys = ADDED_KEYS.filter { body.s(it).isNotEmpty() }
        return rows.lastOrNull { r -> keys.all { r.s(it) == body.s(it) } }
    }

    /** Verify the credentials and that the user's group may write. Returns the auth header. */
    fun checkWriteUser(url: String, username: String, password: String): String {
        val auth = Ros.basicAuth(username, password)
        val policy: String
        val group: String
        try {
            group = Ros.query(url, auth, "/user", "name" to username, ".proplist" to "group").firstOrNull()?.s("group") ?: ""
            policy = if (group.isEmpty()) "" else
                Ros.query(url, auth, "/user/group", "name" to group, ".proplist" to "policy").firstOrNull()?.s("policy") ?: ""
        } catch (e: Exception) {
            throw Ros.describe(e, url)
        }
        if (policy.isNotEmpty()) {
            val granted = policy.split(",").map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("!") }.toSet()
            val missing = listOf("read", "write", "rest-api").filter { it !in granted }
            if (missing.isNotEmpty()) {
                val noun = if (missing.size == 1) "policy" else "policies"
                throw RouterError("\"$username\" can sign in but can't make changes. Its group \"$group\" is missing the ${missing.joinToString(", ")} $noun.", 403)
            }
        }
        return auth
    }

    private fun ruleKind(c: String): String = if (c.startsWith("$TAG: ")) c.removePrefix("$TAG: ").substringBefore(' ') else ""

    private fun filterRules(url: String, auth: String) =
        Ros.query(url, auth, "/ip/firewall/filter", ".proplist" to ".id,comment,tls-host,dynamic")

    /** Create the fixed rules in RULES order above every rule of yours; returns kind -> id. */
    private fun ensureRules(url: String, auth: String): Map<String, String> {
        val existing = filterRules(url, auth)
        val present = LinkedHashMap<String, String>()
        var firstUser: String? = null
        var nextUser: String? = null
        for (r in existing) {
            val k = ruleKind(r.s("comment"))
            if (k.isNotEmpty()) {
                present.putIfAbsent(k, r.s(".id"))
                nextUser = null
            } else if (r.s("dynamic") != "true") { // RouterOS adds dynamic rules itself; they can't be placed against
                if (firstUser == null) firstUser = r.s(".id")
                if (nextUser == null) nextUser = r.s(".id")
            }
        }
        // Right below our own rules when there are any, so a new accept rule never lands above a block.
        if (present.isNotEmpty() && nextUser != null) firstUser = nextUser
        val order = RULES.map { it.first }
        RULES.forEachIndexed { i, (kind, spec) ->
            if (kind in present) return@forEachIndexed
            val before = order.drop(i + 1).firstNotNullOfOrNull { present[it] } ?: firstUser
            val c = comment("$kind (added automatically; delete to undo)")
            val body = JSONObject(spec).put("comment", c)
            if (!before.isNullOrEmpty()) body.put("place-before", before)
            val created = write(url, auth, "PUT", "/ip/firewall/filter", body)
            if (created is JSONObject && created.s(".id").isNotEmpty()) present[kind] = created.s(".id")
        }
        return present
    }

    private fun ensureNatRules(url: String, auth: String, group: String = "apps") {
        class Row(val id: String, val kind: String, val dynamic: Boolean)
        val rows = Ros.query(url, auth, "/ip/firewall/nat", ".proplist" to ".id,comment,dynamic")
            .map { Row(it.s(".id"), ruleKind(it.s("comment")), it.s("dynamic") == "true") }.toMutableList()
        val order = NAT_RULES.map { it.first }
        NAT_RULES.forEachIndexed { i, (kind, spec) ->
            if (!kind.startsWith("$group-") || rows.any { it.kind == kind }) return@forEachIndexed
            val at = rows.indexOfFirst { !it.dynamic && it.kind !in order.take(i) }
            val body = JSONObject(spec).put("comment", comment("$kind (added automatically; delete to undo)"))
            if (at >= 0) body.put("place-before", rows[at].id)
            val created = write(url, auth, "PUT", "/ip/firewall/nat", body)
            if (created is JSONObject && created.s(".id").isNotEmpty())
                rows.add(if (at >= 0) at else rows.size, Row(created.s(".id"), kind, false))
        }
    }

    /** The server the DNS forward entries use: the router's own first DNS server. */
    private fun dnsUpstream(url: String, auth: String): String {
        val cfg = Ros.first(Ros.get(url, auth, "/ip/dns"))
        for (field in listOf("servers", "dynamic-servers")) {
            cfg.s(field).split(",").map { it.trim() }.firstOrNull { Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(it) }?.let { return it }
        }
        return "1.1.1.1"
    }

    private fun dnsStatic(url: String, auth: String) = Ros.query(url, auth, "/ip/dns/static", ".proplist" to ".id,name,comment")

    /** DNS forward entries that fill [list], plus host names resolved ahead of time. */
    private fun ensureDnsList(url: String, auth: String, kind: String, list: String, domains: List<String>, hosts: List<String>, upstream: String) {
        val have = dnsStatic(url, auth).filter { ruleKind(it.s("comment")) == kind }.map { it.s("name") }.toSet()
        for (d in domains) {
            if (d in have) continue
            write(url, auth, "PUT", "/ip/dns/static", JSONObject().put("name", d).put("type", "FWD").put("forward-to", upstream)
                .put("match-subdomain", "yes").put("address-list", list)
                .put("comment", comment("$kind $d (added automatically; delete to undo)")))
        }
        val listed = Ros.query(url, auth, "/ip/firewall/address-list", "list" to list, ".proplist" to ".id,address").map { it.s("address") }.toSet()
        for (h in hosts) {
            if (h !in listed) write(url, auth, "PUT", "/ip/firewall/address-list",
                JSONObject().put("list", list).put("address", h).put("comment", comment("$kind host")))
        }
    }

    private fun removeDnsList(url: String, auth: String, kind: String, list: String) {
        dnsStatic(url, auth).filter { ruleKind(it.s("comment")) == kind }.forEach { remove(url, auth, "/ip/dns/static", it.s(".id")) }
        Ros.query(url, auth, "/ip/firewall/address-list", "list" to list, ".proplist" to ".id,dynamic")
            .filter { it.s("dynamic") != "true" }.forEach { remove(url, auth, "/ip/firewall/address-list", it.s(".id")) }
    }

    private fun ensureDohGuard(url: String, auth: String, upstream: String) {
        ensureDnsList(url, auth, "doh", DOH_LIST, DOH_DOMAINS, emptyList(), upstream)
        val listed = Ros.query(url, auth, "/ip/firewall/address-list", "list" to DOH_LIST, ".proplist" to ".id,address").map { it.s("address") }.toSet()
        for (ip in DOH_IPS) if (ip !in listed) write(url, auth, "PUT", "/ip/firewall/address-list",
            JSONObject().put("list", DOH_LIST).put("address", ip).put("comment", comment("doh resolver")))
    }

    /** One reject rule for the app, above limit-out; old server-name (tls-host) rules are removed. */
    private fun ensureAppRules(url: String, auth: String, key: String) {
        val present = ensureRules(url, auth)
        val ours = filterRules(url, auth).filter { ruleKind(it.s("comment")) == "app-$key" }
        ours.filter { it.s("tls-host").isNotEmpty() }.forEach { remove(url, auth, "/ip/firewall/filter", it.s(".id")) }
        if (ours.none { it.s("tls-host").isEmpty() }) {
            write(url, auth, "PUT", "/ip/firewall/filter", JSONObject()
                .put("chain", "forward").put("action", "reject").put("reject-with", "icmp-admin-prohibited")
                .put("src-address-list", APP_LIST_PREFIX + key).put("dst-address-list", APP_DST_PREFIX + key)
                .put("comment", comment("app-$key (added automatically; delete to undo)"))
                .put("place-before", present["limit-out"]))
        }
    }

    private fun removeAppRules(url: String, auth: String, key: String) {
        filterRules(url, auth).filter { ruleKind(it.s("comment")) == "app-$key" }.forEach { remove(url, auth, "/ip/firewall/filter", it.s(".id")) }
        removeDnsList(url, auth, "app-$key", APP_DST_PREFIX + key)
    }

    /** Make the device's blocked apps exactly [apps]. */
    fun setApps(url: String, auth: String, ip: String, label: String, apps: List<String>) {
        val want = APP_KEYS.filter { it in apps }
        val current = HashMap<String, List<String>>()
        for (key in APP_KEYS) {
            val ids = listEntries(url, auth, APP_LIST_PREFIX + key, ip).map { it.s(".id") }
            if (ids.isNotEmpty()) current[key] = ids
        }
        var upstream = "1.1.1.1"
        if (want.isNotEmpty()) {
            ensureRules(url, auth)
            ensureNatRules(url, auth)
            upstream = dnsUpstream(url, auth)
            ensureDohGuard(url, auth, upstream)
        }
        for (key in want) {
            ensureAppRules(url, auth, key)
            val app = APP_CATALOG.first { it.key == key }
            ensureDnsList(url, auth, "app-$key", APP_DST_PREFIX + key, app.domains, app.hosts, upstream)
            if (key !in current) write(url, auth, "PUT", "/ip/firewall/address-list",
                JSONObject().put("list", APP_LIST_PREFIX + key).put("address", ip).put("comment", comment(label)))
        }
        for ((key, ids) in current) {
            if (key in want) continue
            ids.forEach { remove(url, auth, "/ip/firewall/address-list", it) }
        }
        // Remove the rules of every app no device blocks any more (also tidies up
        // rules left behind by an interrupted change).
        val ruled = (filterRules(url, auth).map { ruleKind(it.s("comment")) } + dnsStatic(url, auth).map { ruleKind(it.s("comment")) })
            .filter { it.startsWith("app-") }.map { it.removePrefix("app-") }.toSet()
        for (key in ruled - want.toSet()) {
            if (Ros.query(url, auth, "/ip/firewall/address-list", "list" to APP_LIST_PREFIX + key, ".proplist" to ".id").isEmpty()) {
                removeAppRules(url, auth, key)
            }
        }
        listEntries(url, auth, APPS_LIST, ip).forEach { remove(url, auth, "/ip/firewall/address-list", it.s(".id")) }
        if (want.isNotEmpty()) {
            write(url, auth, "PUT", "/ip/firewall/address-list",
                JSONObject().put("list", APPS_LIST).put("address", ip).put("comment", comment("$label | apps=${want.joinToString(",")}")))
            // Answers cached before the forward entries existed never reached the lists.
            try { write(url, auth, "POST", "/ip/dns/cache/flush", JSONObject()) } catch (_: Exception) {}
        }
        dropConnections(url, auth, ip)
    }

    /**
     * Remove a device's tracked connections so a change applies immediately. Best effort: one
     * that is already gone makes the router refuse the whole batch, so what is left is retried in
     * smaller batches. Only connections open at the start are removed, not new ones made meanwhile.
     */
    private fun dropConnections(url: String, auth: String, ip: String) {
        var targets: Set<String>? = null
        for (size in listOf(50, 10, 1)) {
            val ids = try {
                Ros.query(url, auth, "/ip/firewall/connection", ".proplist" to ".id,src-address,dst-address")
                    .filter { ip == stripPort(it.s("src-address")) || ip == stripPort(it.s("dst-address")) }
                    .map { it.s(".id") }.filter { it.isNotEmpty() }.toSet()
            } catch (_: Exception) {
                continue
            }
            val left = targets?.intersect(ids) ?: ids
            targets = left
            if (left.isEmpty()) break
            for (chunk in (if (size == 1) left.take(40) else left.toList()).chunked(size)) {
                try {
                    write(url, auth, "POST", "/ip/firewall/connection/remove", JSONObject().put(".id", chunk.joinToString(",")))
                } catch (_: Exception) {
                }
            }
        }
    }

    private fun listEntries(url: String, auth: String, list: String, ip: String) =
        Ros.query(url, auth, "/ip/firewall/address-list", "list" to list, "address" to ip, ".proplist" to ".id")

    private fun remove(url: String, auth: String, menu: String, id: String) =
        write(url, auth, "POST", "$menu/remove", JSONObject().put(".id", id))

    fun setLimit(url: String, auth: String, ip: String, label: String, downBps: Long, upBps: Long) {
        val name = "$QUEUE_PREFIX$ip"
        val queues = Ros.query(url, auth, "/queue/simple", "name" to name, ".proplist" to ".id")
        val entries = listEntries(url, auth, LIMIT_LIST, ip)
        if (downBps == 0L && upBps == 0L) {
            queues.forEach { remove(url, auth, "/queue/simple", it.s(".id")) }
            entries.forEach { remove(url, auth, "/ip/firewall/address-list", it.s(".id")) }
            return
        }
        ensureRules(url, auth)
        val maxLimit = "$upBps/$downBps" // RouterOS order is upload/download from the device's side
        if (queues.isNotEmpty()) {
            write(url, auth, "POST", "/queue/simple/set",
                JSONObject().put(".id", queues[0].s(".id")).put("max-limit", maxLimit).put("disabled", "false"))
        } else {
            val body = JSONObject().put("name", name).put("target", "$ip/32").put("max-limit", maxLimit).put("comment", comment(label))
            Ros.query(url, auth, "/queue/simple", ".proplist" to ".id").firstOrNull()?.let { body.put("place-before", it.s(".id")) }
            write(url, auth, "PUT", "/queue/simple", body)
        }
        if (entries.isEmpty()) {
            write(url, auth, "PUT", "/ip/firewall/address-list",
                JSONObject().put("list", LIMIT_LIST).put("address", ip).put("comment", comment(label)))
        }
        dropConnections(url, auth, ip) // FastTracked connections restart and get limited
    }

    private fun vpnRules(url: String, auth: String, ip: String) =
        Ros.query(url, auth, "/routing/rule", "table" to VPN_TABLE, ".proplist" to ".id,src-address,disabled")
            .filter { it.s("src-address").removeSuffix("/32") == ip }

    /** Needs a "vpn" routing table, plus a rule keeping LAN traffic in main ahead of the device rules. */
    private fun ensureVpnReady(url: String, auth: String) {
        if (Ros.query(url, auth, "/routing/table", "name" to VPN_TABLE, ".proplist" to ".id").isEmpty())
            throw RouterError("The router has no \"$VPN_TABLE\" routing table. Set up the VPN tunnel on the router first " +
                "(a routing table named $VPN_TABLE whose default route goes through the tunnel).", 409)
        val rules = Ros.query(url, auth, "/routing/rule", ".proplist" to ".id,dst-address,table")
        if (rules.none { it.s("dst-address") == VPN_LAN_NET && it.s("table") == "main" }) {
            val body = JSONObject().put("dst-address", VPN_LAN_NET).put("action", "lookup-only-in-table").put("table", "main")
                .put("comment", comment("vpn-lan (added automatically; delete to undo)"))
            rules.firstOrNull()?.s(".id")?.takeIf { it.isNotEmpty() }?.let { body.put("place-before", it) }
            write(url, auth, "PUT", "/routing/rule", body)
        }
    }

    /** What the user typed (an address, a range or a site) -> label and IPv4 ranges. */
    private fun vpnDirectTargets(target: String): Pair<String, List<String>> {
        var text = target.trim().lowercase().replace(Regex("^[a-z]+://"), "").trim()
        fun num(ip: String): Long? {
            val p = ip.split(".").map { it.toIntOrNull() ?: return null }
            return if (p.size == 4 && p.all { it in 0..255 }) p.fold(0L) { a, b -> a * 256 + b } else null
        }
        fun range(ip: Long, bits: Int): String {
            val n = ip and (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
            return "${n shr 24}.${(n shr 16) and 255}.${(n shr 8) and 255}.${n and 255}/$bits"
        }
        val m = Regex("(\\d+\\.\\d+\\.\\d+\\.\\d+)(?:/(\\d{1,2}))?").matchEntire(text)
        val nets: List<Pair<Long, Int>>
        if (m != null) {
            val bits = m.groupValues[2].ifEmpty { "32" }.toInt()
            val ip = num(m.groupValues[1])
            if (ip == null || bits !in 8..32) throw RouterError("Enter an IPv4 address or a range no larger than /8.", 400)
            nets = listOf(ip to bits)
        } else {
            text = text.substringBefore('/').substringBefore(':')
            if (!Regex("([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+[a-z]{2,}").matches(text))
                throw RouterError("Enter a site such as example.com, an IP address, or a range such as 203.0.113.0/24.", 400)
            val found = try {
                java.net.InetAddress.getAllByName(text).filterIsInstance<java.net.Inet4Address>().mapNotNull { num(it.hostAddress ?: "") }
            } catch (e: java.net.UnknownHostException) { emptyList() }
            if (found.isEmpty()) throw RouterError("The name $text could not be found.", 400)
            nets = found.map { it to 24 }
        }
        for ((ip, _) in nets) {
            val a = (ip shr 24).toInt(); val b = ((ip shr 16) and 255).toInt()
            if (a == 10 || a == 127 || a == 0 || a >= 224 || (a == 192 && b == 168) || (a == 172 && b in 16..31) || (a == 169 && b == 254))
                throw RouterError("Local network addresses never go through the VPN, so they don't need an exception.", 400)
        }
        return text to nets.map { range(it.first, it.second) }.distinct().sorted()
    }

    /** Send a site or range outside the VPN, for every device: a routing rule ahead of the device rules. */
    fun addVpnDirect(url: String, auth: String, target: String) {
        val (label, nets) = vpnDirectTargets(target)
        val rules = Ros.query(url, auth, "/routing/rule", ".proplist" to ".id,dst-address,table")
        val have = rules.filter { it.s("table") == "main" }.map { it.s("dst-address") }.toSet()
        val firstVpn = rules.firstOrNull { it.s("table") == VPN_TABLE }?.s(".id")
        for (net in nets) {
            if (net in have) continue
            val body = JSONObject().put("dst-address", net).put("action", "lookup").put("table", "main").put("comment", comment("vpn-direct $label"))
            if (!firstVpn.isNullOrEmpty()) body.put("place-before", firstVpn)
            write(url, auth, "PUT", "/routing/rule", body)
        }
    }

    fun removeVpnDirect(url: String, auth: String, id: String) {
        if (Ros.query(url, auth, "/routing/rule", ".proplist" to ".id,comment").any { it.s(".id") == id && isVpnDirect(it.s("comment")) })
            remove(url, auth, "/routing/rule", id)
    }

    fun isVpnDirect(c: String) = ruleKind(c) == "vpn-direct"

    /** Route the device's internet traffic through the VPN table, or back to normal. */
    fun setVpn(url: String, auth: String, ip: String, label: String, on: Boolean) {
        val existing = vpnRules(url, auth, ip)
        val entries = listEntries(url, auth, VPN_LIST, ip)
        if (on) {
            ensureVpnReady(url, auth)
            ensureRules(url, auth)
            ensureNatRules(url, auth, "vpn")
            if (entries.isEmpty())
                write(url, auth, "PUT", "/ip/firewall/address-list", JSONObject().put("list", VPN_LIST).put("address", ip).put("comment", comment(label)))
            if (existing.isEmpty()) {
                write(url, auth, "PUT", "/routing/rule", JSONObject().put("src-address", "$ip/32").put("action", "lookup")
                    .put("table", VPN_TABLE).put("comment", comment("vpn $label")))
            } else {
                existing.filter { it.s("disabled") == "true" }.forEach {
                    write(url, auth, "POST", "/routing/rule/set", JSONObject().put(".id", it.s(".id")).put("disabled", "false"))
                }
            }
        } else {
            existing.forEach { remove(url, auth, "/routing/rule", it.s(".id")) }
            entries.forEach { remove(url, auth, "/ip/firewall/address-list", it.s(".id")) }
        }
        dropConnections(url, auth, ip)
    }

    fun setBlocked(url: String, auth: String, ip: String, label: String, blocked: Boolean) {
        val entries = listEntries(url, auth, BLOCK_LIST, ip)
        if (blocked) {
            ensureRules(url, auth)
            if (entries.isEmpty()) {
                write(url, auth, "PUT", "/ip/firewall/address-list",
                    JSONObject().put("list", BLOCK_LIST).put("address", ip).put("comment", comment(label)))
            }
            dropConnections(url, auth, ip)
        } else {
            entries.forEach { remove(url, auth, "/ip/firewall/address-list", it.s(".id")) }
        }
    }
}
