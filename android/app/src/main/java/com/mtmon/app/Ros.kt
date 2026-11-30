package com.mtmon.app

import android.util.Base64
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.json.JSONTokener
import java.io.IOException
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLEncoder
import java.net.UnknownHostException
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/** A router problem described in words the user can act on, plus the HTTP status to report. */
class RouterError(message: String, val status: Int = 502) : Exception(message)

/** Input the user can fix (bad port, missing name...). */
class BadRequest(message: String, val status: Int = 400) : Exception(message)

class HttpStatusError(val code: Int, val reason: String, val detail: String) : IOException("HTTP $code $reason")

/** Minimal RouterOS v7 REST client (HttpURLConnection + org.json, no dependencies). */
object Ros {
    const val TIMEOUT_MS = 6000
    private val pool = Executors.newFixedThreadPool(12)

    // RouterOS www-ssl uses self-signed certificates, so router connections skip verification.
    private val trustAllFactory: SSLSocketFactory by lazy {
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        })
        SSLContext.getInstance("TLS").apply { init(null, trustAll, SecureRandom()) }.socketFactory
    }

    fun basicAuth(user: String, pass: String): String =
        "Basic " + Base64.encodeToString("$user:$pass".toByteArray(Charsets.UTF_8), Base64.NO_WRAP)

    fun request(baseUrl: String, auth: String, method: String, path: String, body: JSONObject? = null,
                timeoutMs: Int = TIMEOUT_MS): Any? {
        val conn = URL("$baseUrl/rest$path").openConnection() as HttpURLConnection
        if (conn is HttpsURLConnection) {
            conn.sslSocketFactory = trustAllFactory
            conn.hostnameVerifier = HostnameVerifier { _, _ -> true }
        }
        conn.connectTimeout = TIMEOUT_MS
        conn.readTimeout = timeoutMs
        conn.useCaches = false
        conn.requestMethod = method
        conn.setRequestProperty("Authorization", auth)
        conn.setRequestProperty("Accept", "application/json")
        try {
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            }
            val code = conn.responseCode
            val stream = if (code >= 400) conn.errorStream else conn.inputStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            if (code >= 400) {
                var detail = ""
                try {
                    val o = JSONObject(text)
                    detail = o.optString("detail").ifEmpty { o.optString("message") }
                } catch (_: Exception) {
                }
                throw HttpStatusError(code, conn.responseMessage ?: "", detail)
            }
            if (text.isBlank()) return null
            return JSONTokener(text).nextValue()
        } finally {
            conn.disconnect()
        }
    }

    fun get(baseUrl: String, auth: String, path: String): Any? = request(baseUrl, auth, "GET", path)

    /** GET with equality filters, e.g. query(url, auth, "/ip/firewall/address-list", "list" to "x"). */
    fun query(baseUrl: String, auth: String, path: String, vararg filters: Pair<String, String>): List<JSONObject> {
        val qs = filters.joinToString("&") { (k, v) -> "${enc(k)}=${enc(v)}" }
        return asList(get(baseUrl, auth, if (qs.isEmpty()) path else "$path?$qs"))
    }

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8").replace("%2C", ",").replace("%2A", "*")

    /** Run several GETs at once. Optional menus fall back to [] on any error. */
    fun fetchMany(baseUrl: String, auth: String, required: Map<String, String>,
                  optional: Map<String, String> = emptyMap()): Map<String, Any?> {
        val futures = (required + optional).mapValues { (_, p) -> pool.submit(Callable { get(baseUrl, auth, p) }) }
        val out = HashMap<String, Any?>()
        var firstError: Throwable? = null
        for ((key, fut) in futures) {
            try {
                out[key] = fut.get()
            } catch (e: Exception) {
                val cause = e.cause ?: e
                if (key in optional) out[key] = JSONArray()
                else if (firstError == null) firstError = cause
            }
        }
        firstError?.let { throw it }
        return out
    }

    fun asList(data: Any?): List<JSONObject> = when (data) {
        is JSONArray -> (0 until data.length()).mapNotNull { data.optJSONObject(it) }
        is JSONObject -> listOf(data)
        else -> emptyList()
    }

    fun first(data: Any?): JSONObject = asList(data).firstOrNull() ?: JSONObject()

    fun describe(e: Throwable, url: String): RouterError = when (e) {
        is RouterError -> e
        is HttpStatusError -> when (e.code) {
            401 -> RouterError("The router rejected the username or password.", 401)
            403 -> RouterError("This router user is not allowed to use the REST API. " +
                    "Give its group the \"read\" and \"rest-api\" policies.", 403)
            404 -> RouterError("The router has no REST API at this address. RouterOS v7.1 or newer is required.")
            else -> RouterError("The router answered with HTTP ${e.code} ${e.reason}.")
        }
        is SSLException -> RouterError("Secure connection to $url failed. Check that www-ssl has a " +
                "certificate, or switch to HTTP on port 80.")
        is SocketTimeoutException -> RouterError("$url did not respond within ${TIMEOUT_MS / 1000} seconds.", 504)
        is UnknownHostException -> RouterError("The router name in $url could not be resolved.")
        is NoRouteToHostException -> RouterError("No route to $url. Is the phone connected to the router's Wi-Fi?")
        is ConnectException -> RouterError("$url refused the connection. Check that the phone is on the " +
                "router's Wi-Fi and that the www-ssl (HTTPS) or www (HTTP) service is enabled under IP > Services.")
        is JSONException -> RouterError("The router sent a response that is not REST API JSON.")
        else -> RouterError("Could not reach $url: ${e.message ?: e.javaClass.simpleName}.")
    }
}

fun pInt(v: String?): Long = v?.trim()?.toLongOrNull() ?: 0L

fun JSONObject.s(key: String): String = if (has(key) && !isNull(key)) optString(key, "") else ""

/** "12500/480000" -> (12500, 480000) */
fun pairSlash(v: String?): Pair<Long, Long> {
    if (v == null || !v.contains('/')) return 0L to 0L
    val (a, b) = v.split('/', limit = 2)
    return pInt(a) to pInt(b)
}

/** "192.168.1.5:443" -> "192.168.1.5" */
fun stripPort(addr: String): String = if (addr.count { it == ':' } == 1) addr.substringBeforeLast(':') else addr

/** "2w3d04:05:06" or "1d2h3m4s" -> seconds */
fun parseRosDuration(text: String?): Long {
    if (text.isNullOrEmpty()) return 0
    var rest: String = text
    var total = 0L
    val clock = Regex("(\\d+):(\\d{2}):(\\d{2})$").find(rest)
    if (clock != null) {
        val (h, m, s) = clock.destructured
        total += h.toLong() * 3600 + m.toLong() * 60 + s.toLong()
        rest = rest.substring(0, clock.range.first)
    }
    val mult = mapOf('w' to 604800L, 'd' to 86400L, 'h' to 3600L, 'm' to 60L, 's' to 1L)
    for (m in Regex("(\\d+)([wdhms])").findAll(rest)) {
        total += m.groupValues[1].toLong() * (mult[m.groupValues[2][0]] ?: 0L)
    }
    return total
}
