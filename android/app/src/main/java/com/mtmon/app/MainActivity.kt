package com.mtmon.app

import android.app.Activity
import android.content.ContentValues
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.util.Log
import android.webkit.ConsoleMessage
import android.content.res.Configuration
import android.net.wifi.WifiManager
import android.os.Bundle
import android.provider.MediaStore
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.Toast
import org.json.JSONObject
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private lateinit var web: WebView
    private lateinit var backend: Backend
    private var multicastLock: WifiManager.MulticastLock? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        backend = Backend.get(this)

        web = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            webChromeClient = object : WebChromeClient() { // also enables confirm() dialogs
                override fun onConsoleMessage(m: ConsoleMessage): Boolean {
                    if (debuggable) Log.i(TAG, "console: ${m.message()} (${m.sourceId()}:${m.lineNumber()})")
                    return super.onConsoleMessage(m)
                }
            }
            webViewClient = object : WebViewClient() {
                // The dashboard is a single page; never navigate away from it.
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) = true
            }
            addJavascriptInterface(Bridge(), "MTBridge")
        }

        // Pad for the status/navigation bars and the keyboard (edge-to-edge on Android 15+).
        val root = FrameLayout(this)
        root.addView(web, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        root.setOnApplyWindowInsetsListener { v, insets ->
            val b = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime() or WindowInsets.Type.displayCutout())
            v.setPadding(b.left, b.top, b.right, b.bottom)
            WindowInsets.CONSUMED
        }
        setContentView(root)
        applySystemBarStyle()

        val html = assets.open("index.html").bufferedReader().use { it.readText() }
        // A fixed https origin keeps localStorage (theme, columns, sort) between launches.
        web.loadDataWithBaseURL("https://mikrotik-monitor.app/", html, "text/html", "utf-8", null)
        if (debuggable) WebView.setWebContentsDebuggingEnabled(true)
    }

    private val debuggable get() = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    /** Debug builds only: `adb shell am start -n com.mtmon.app/.MainActivity --es js "<code>"` runs code in the page. */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val js = intent.getStringExtra("js") ?: return
        if (!debuggable) return
        web.evaluateJavascript(js) { Log.i(TAG, "js-result: $it") }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        applySystemBarStyle()
    }

    private fun applySystemBarStyle() {
        val night = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
        val flags = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window.insetsController?.setSystemBarsAppearance(if (night) 0 else flags, flags)
    }

    override fun onResume() {
        super.onResume()
        web.onResume()
        backend.foreground = true
        // Lets the app hear MikroTik discovery broadcasts while it's on screen.
        val wifi = applicationContext.getSystemService(WIFI_SERVICE) as WifiManager
        multicastLock = wifi.createMulticastLock("mtmon-discovery").apply { setReferenceCounted(false); acquire() }
    }

    override fun onPause() {
        backend.foreground = false
        backend.saveNow()
        multicastLock?.release()
        multicastLock = null
        web.onPause()
        super.onPause()
    }

    @Deprecated("Handles back on older Android versions too")
    override fun onBackPressed() {
        // Close an open dialog first; otherwise leave the app.
        web.evaluateJavascript("(function(){var d=document.querySelector('dialog[open]');if(d){d.close();return true}return false})()") {
            if (it != "true") moveTaskToBack(true)
        }
    }

    companion object { private const val TAG = "MTMON" }

    private inner class Bridge {
        private val pool = Executors.newCachedThreadPool()

        @JavascriptInterface
        fun request(id: Int, method: String, path: String, body: String) {
            pool.execute {
                val (status, json) = try {
                    backend.handle(method, path, body)
                } catch (e: Exception) {
                    500 to JSONObject().put("error", "Internal error: ${e.message ?: e.javaClass.simpleName}")
                }
                val js = "window.__mtResolve($id,$status,${JSONObject.quote(json.toString())})"
                runOnUiThread { web.evaluateJavascript(js, null) }
            }
        }

        @JavascriptInterface
        fun saveFile(name: String, mime: String, content: String) {
            pool.execute {
                val msg = try {
                    val values = ContentValues().apply {
                        put(MediaStore.Downloads.DISPLAY_NAME, name)
                        put(MediaStore.Downloads.MIME_TYPE, mime)
                        put(MediaStore.Downloads.IS_PENDING, 1)
                    }
                    val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                        ?: throw IllegalStateException("no storage")
                    contentResolver.openOutputStream(uri)?.use { it.write(content.toByteArray(Charsets.UTF_8)) }
                    values.clear()
                    values.put(MediaStore.Downloads.IS_PENDING, 0)
                    contentResolver.update(uri, values, null, null)
                    "Saved $name to Downloads"
                } catch (e: Exception) {
                    "Couldn't save the file: ${e.message}"
                }
                runOnUiThread { Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show() }
            }
        }
    }
}
