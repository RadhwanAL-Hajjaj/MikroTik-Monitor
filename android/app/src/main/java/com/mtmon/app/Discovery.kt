package com.mtmon.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** MikroTik Neighbor Discovery (MNDP, UDP 5678): passive listening plus active probes. */
class Discovery(private val context: Context) : Thread("mndp") {
    private val lock = Any()
    private val routers = HashMap<String, JSONObject>()
    @Volatile private var listening = false
    @Volatile private var error: String? = null

    init { isDaemon = true }

    override fun run() {
        val sock = try {
            DatagramSocket(null).apply {
                reuseAddress = true
                broadcast = true
                bind(InetSocketAddress(PORT))
            }
        } catch (e: Exception) {
            error = "Router discovery is off: UDP port $PORT is unavailable (${e.message}). Enter the router address manually."
            return
        }
        listening = true
        probe()
        val buf = ByteArray(4096)
        while (true) {
            try {
                val pkt = DatagramPacket(buf, buf.size)
                sock.receive(pkt)
                val info = parse(pkt.data.copyOf(pkt.length), pkt.address.hostAddress ?: continue) ?: continue
                val key = info.s("mac").ifEmpty { info.s("ip") }
                synchronized(lock) {
                    val merged = routers[key] ?: JSONObject()
                    for (k in info.keys()) {
                        val v = info.get(k)
                        if (v !is String || v.isNotEmpty()) merged.put(k, v)
                    }
                    routers[key] = merged
                }
            } catch (_: Exception) {
                sleep(200)
            }
        }
    }

    fun probe() {
        Thread {
            try {
                DatagramSocket().use { s ->
                    s.broadcast = true
                    val data = ByteArray(4)
                    s.send(DatagramPacket(data, data.size, InetAddress.getByName("255.255.255.255"), PORT))
                }
            } catch (_: Exception) {
            }
        }.start()
    }

    fun snapshot(): JSONObject {
        val now = System.currentTimeMillis() / 1000.0
        val list = ArrayList<JSONObject>()
        synchronized(lock) {
            val it = routers.entries.iterator()
            while (it.hasNext()) {
                val (_, r) = it.next()
                val age = (now - r.optDouble("last_seen", now)).toLong().coerceAtLeast(0)
                if (age > 600) { it.remove(); continue }
                list.add(JSONObject(r.toString()).put("age_sec", age))
            }
        }
        list.sortBy { it.s("identity").ifEmpty { it.s("ip") }.lowercase() }
        if (list.isNotEmpty()) {
            val net = localNet()
            for (r in list) resolveAddress(r, list, net)
        }
        return JSONObject().put("listening", listening).put("error", error ?: JSONObject.NULL)
            .put("routers", JSONArray(list))
    }

    /** This phone's IPv4 subnets (network, prefix) and default gateway on its Wi-Fi/Ethernet. */
    private inner class LocalNet(val subnets: List<Pair<Long, Int>>, val gateway: String?) {
        fun contains(ip: String): Boolean {
            val a = ipToLong(ip) ?: return false
            return subnets.any { (net, prefix) ->
                val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
                (a and mask) == (net and mask)
            }
        }
    }

    private fun ipToLong(ip: String): Long? {
        val parts = ip.split('.')
        if (parts.size != 4) return null
        return parts.fold(0L) { acc, p -> (acc shl 8) or (p.toIntOrNull()?.takeIf { it in 0..255 } ?: return null).toLong() }
    }

    private fun localNet(): LocalNet {
        return try {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            @Suppress("DEPRECATION")
            val network = cm.allNetworks.firstOrNull { n ->
                cm.getNetworkCapabilities(n)?.let {
                    !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                        (it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || it.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
                } == true
            } ?: cm.activeNetwork
            val lp = network?.let { cm.getLinkProperties(it) } ?: return LocalNet(emptyList(), null)
            val subnets = lp.linkAddresses.mapNotNull { la ->
                (la.address as? Inet4Address)?.hostAddress?.let { ipToLong(it) }?.let { it to la.prefixLength }
            }
            val gw = lp.routes.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }?.gateway?.hostAddress
            LocalNet(subnets, gw)
        } catch (e: Exception) {
            LocalNet(emptyList(), null)
        }
    }

    /**
     * MNDP announces only the first address of an interface, so a router with several subnets on
     * one bridge announces an address that may not be on this phone's subnet. Android can't read
     * the ARP table to prove which device the gateway is, so the gateway address is used only when
     * exactly one router announces an address outside this phone's subnets.
     */
    private fun resolveAddress(r: JSONObject, all: List<JSONObject>, net: LocalNet) {
        val ip = r.s("ip")
        r.put("verified", false)
        if (net.subnets.isEmpty() || net.contains(ip)) { r.put("connect_ip", ip).put("via", "direct"); return }
        val gw = net.gateway
        val outside = all.count { it.s("ip").isNotEmpty() && !net.contains(it.s("ip")) }
        if (gw != null && net.contains(gw) && outside == 1) r.put("connect_ip", gw).put("via", "gateway")
        else r.put("connect_ip", ip).put("via", "routed")
    }

    private fun parse(data: ByteArray, srcIp: String): JSONObject? {
        if (data.size < 4) return null
        val info = JSONObject().put("ip", srcIp).put("mac", "").put("identity", "").put("version", "")
            .put("platform", "").put("board", "").put("interface", "").put("uptime", "")
            .put("last_seen", System.currentTimeMillis() / 1000.0)
        var off = 4
        while (off + 4 <= data.size) {
            val type = ((data[off].toInt() and 0xFF) shl 8) or (data[off + 1].toInt() and 0xFF)
            val len = ((data[off + 2].toInt() and 0xFF) shl 8) or (data[off + 3].toInt() and 0xFF)
            off += 4
            if (off + len > data.size) break
            val v = data.copyOfRange(off, off + len)
            off += len
            val text = { String(v, Charsets.UTF_8).trim('\u0000') }
            when (type) {
                1 -> if (len == 6) info.put("mac", v.joinToString(":") { "%02X".format(it.toInt() and 0xFF) })
                5 -> info.put("identity", text())
                7 -> info.put("version", text())
                8 -> info.put("platform", text())
                10 -> if (len == 4) info.put("uptime", formatUptime(ByteBuffer.wrap(v).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL))
                12 -> info.put("board", text())
                16 -> info.put("interface", text())
            }
        }
        if (info.s("mac").isEmpty() && info.s("identity").isEmpty() && info.s("board").isEmpty()) return null
        return info
    }

    private fun formatUptime(sec: Long): String {
        val d = sec / 86400; val h = sec % 86400 / 3600; val m = sec % 3600 / 60
        return buildString { if (d > 0) append("${d}d"); if (h > 0) append("${h}h"); append("${m}m") }
    }

    companion object { const val PORT = 5678 }
}
