package com.meridian.securechat

import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.http.SslError
import android.net.wifi.WifiManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.Base64
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import java.security.MessageDigest

/**
 * Meridian Secure Workspace for Android.
 *
 * The workspace itself is the same web interface the PC and the Raspberry Pi open, served by the hub
 * over TLS 1.3, so screens, presets, animations and the in-browser encryption (ECDH P-256 session key,
 * AES-128/256-GCM per trust level via WebCrypto) are identical on all three platforms.
 *
 * This shell adds what a phone needs around it:
 *  - finds the hub on the Wi-Fi network by DNS-SD (_meridian-hub._tcp), no address typing;
 *  - pins the hub by the SHA-256 of its public key: only a certificate with exactly that key is accepted;
 *  - remembers each hub's key (trust on first use) and refuses a hub whose key changed.
 */
class MainActivity : Activity() {
    private data class Hub(val name: String, val address: String, val port: Int, val pin: String)

    private val ui = Handler(Looper.getMainLooper())
    private val prefs by lazy { getSharedPreferences("hubs", Context.MODE_PRIVATE) }
    private lateinit var root: FrameLayout
    private lateinit var web: WebView
    private lateinit var connect: LinearLayout
    private lateinit var status: TextView
    private lateinit var spinner: ProgressBar
    private lateinit var hubList: LinearLayout
    private lateinit var manual: LinearLayout

    private var nsd: NsdManager? = null
    private var discovery: NsdManager.DiscoveryListener? = null
    private var multicast: WifiManager.MulticastLock? = null
    private val found = LinkedHashMap<String, Hub>()
    private val resolveQueue = ArrayDeque<NsdServiceInfo>()
    private var resolving = false

    private var current: Hub? = null
    private var shown = false

    // ---------- Lifecycle ----------

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = BRAND_DARK
        window.navigationBarColor = BRAND_DARK
        root = FrameLayout(this).apply { fitsSystemWindows = true; setBackgroundColor(PAPER) }
        web = buildWebView()
        connect = buildConnectScreen()
        root.addView(web, FrameLayout.LayoutParams(MATCH, MATCH))
        root.addView(connect, FrameLayout.LayoutParams(MATCH, MATCH))
        web.visibility = View.INVISIBLE
        setContentView(root)
        startDiscovery()
    }

    override fun onDestroy() {
        stopDiscovery()
        web.destroy()
        super.onDestroy()
    }

    @Deprecated("Activity.onBackPressed is fine for an app without AndroidX")
    override fun onBackPressed() {
        when {
            connect.visibility != View.VISIBLE && web.canGoBack() -> web.goBack()
            connect.visibility != View.VISIBLE -> showConnect("Choose a hub, or tap one to reconnect.")
            else -> @Suppress("DEPRECATION") super.onBackPressed()
        }
    }

    // ---------- Discovery (DNS-SD / mDNS) ----------

    private fun startDiscovery() {
        found.clear()
        renderHubs()
        status.text = "Looking for the Meridian hub on this network…"
        spinner.visibility = View.VISIBLE
        val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        multicast = wifi.createMulticastLock("meridian-discovery").apply { setReferenceCounted(false); acquire() }
        val manager = getSystemService(Context.NSD_SERVICE) as NsdManager
        nsd = manager
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) = ui.post {
                status.text = "Automatic discovery is unavailable on this network. Enter the hub address below."
                spinner.visibility = View.GONE
                manual.visibility = View.VISIBLE
            }.let { }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onServiceFound(info: NsdServiceInfo) = ui.post { queueResolve(info) }.let { }
            override fun onServiceLost(info: NsdServiceInfo) = ui.post {
                found.remove(info.serviceName)
                renderHubs()
            }.let { }
        }
        discovery = listener
        manager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
        ui.postDelayed({
            if (found.isEmpty() && connect.visibility == View.VISIBLE && current == null) {
                status.text = "No hub answered yet. Make sure the phone is on the same Wi-Fi as the hub, " +
                    "or enter the address below."
                manual.visibility = View.VISIBLE
            }
        }, 6000)
    }

    private fun stopDiscovery() {
        discovery?.let { runCatching { nsd?.stopServiceDiscovery(it) } }
        discovery = null
        multicast?.let { if (it.isHeld) it.release() }
    }

    private fun queueResolve(info: NsdServiceInfo) {
        resolveQueue.addLast(info)
        resolveNext()
    }

    @Suppress("DEPRECATION")
    private fun resolveNext() {
        if (resolving) return
        val next = resolveQueue.removeFirstOrNull() ?: return
        resolving = true
        nsd?.resolveService(next, object : NsdManager.ResolveListener {
            override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) = ui.post {
                resolving = false
                resolveNext()
            }.let { }

            override fun onServiceResolved(info: NsdServiceInfo) = ui.post {
                resolving = false
                val pin = info.attributes["pin"]?.toString(Charsets.US_ASCII)
                val address = info.host?.hostAddress
                if (pin != null && address != null && !address.contains(':')) {
                    found[info.serviceName] = Hub(info.serviceName, address, info.port, pin)
                    renderHubs()
                    autoConnect()
                }
                resolveNext()
            }.let { }
        })
    }

    /** One known hub with the remembered key connects at once; a single new hub asks for one tap. */
    private fun autoConnect() {
        if (current != null || connect.visibility != View.VISIBLE) return
        val trusted = found.values.filter { prefs.getString(it.name, null) == it.pin }
        if (trusted.size == 1) {
            open(trusted[0])
        } else {
            status.text = if (found.size == 1) "Found the hub. Tap it to connect." else "Choose a hub."
            spinner.visibility = View.GONE
        }
    }

    // ---------- Trust ----------

    private fun choose(hub: Hub) {
        val remembered = prefs.getString(hub.name, null)
        when {
            remembered == hub.pin -> open(hub)
            remembered != null -> AlertDialog.Builder(this)
                .setTitle("The hub's key changed")
                .setMessage("\"${hub.name}\" now presents a different key than before:\n\n" +
                    "remembered ${remembered}\nnow ${hub.pin}\n\nSomeone may be impersonating the hub. " +
                    "Only continue if the hub key was replaced on purpose.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Trust the new key") { _, _ -> remember(hub); open(hub) }
                .show()
            else -> AlertDialog.Builder(this)
                .setTitle("Trust this hub?")
                .setMessage("${hub.name}\n${hub.address}:${hub.port}\n\nKey pin\n${hub.pin}\n\n" +
                    "Compare it with the pin the hub printed when it started. The app remembers it and " +
                    "will refuse any other key for this hub.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Trust and connect") { _, _ -> remember(hub); open(hub) }
                .show()
        }
    }

    private fun remember(hub: Hub) {
        prefs.edit().putString(hub.name, hub.pin).apply()
    }

    private fun spkiPin(error: SslError): String? {
        val certificate = error.certificate?.x509Certificate ?: return null
        val digest = MessageDigest.getInstance("SHA-256").digest(certificate.publicKey.encoded)
        return Base64.encodeToString(digest, Base64.NO_WRAP)
    }

    // ---------- Workspace ----------

    private fun open(hub: Hub) {
        current = hub
        shown = false
        status.text = "Connecting to ${hub.name}…"
        spinner.visibility = View.VISIBLE
        web.loadUrl("https://${hub.address}:${hub.port}/")
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun buildWebView() = WebView(this).apply {
        settings.javaScriptEnabled = true
        settings.domStorageEnabled = true
        settings.textZoom = 100
        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        settings.allowFileAccess = false
        settings.allowContentAccess = false
        setBackgroundColor(PAPER)
        webChromeClient = WebChromeClient()
        webViewClient = object : WebViewClient() {
            override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
                val hub = current
                val host = Uri.parse(error.url).host
                // The hub certificate is self-signed, so the platform reports an error for it. It is
                // accepted only for the chosen hub and only if it carries exactly the pinned public key.
                if (hub != null && host == hub.address && spkiPin(error) == hub.pin) {
                    handler.proceed()
                } else {
                    handler.cancel()
                    showConnect("Refused: the hub's certificate does not carry the pinned key. " +
                        "Nothing was sent.")
                }
            }

            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val hub = current ?: return true
                val url = request.url
                return !(url.scheme == "https" && url.host == hub.address && url.port == hub.port)
            }

            override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {}

            override fun onPageFinished(view: WebView, url: String) {
                if (!shown && current != null && connect.visibility == View.VISIBLE) {
                    shown = true
                    reveal()
                }
            }

            override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
                if (request.isForMainFrame) {
                    showConnect("Could not reach ${current?.name ?: "the hub"} (${error.description}). " +
                        "Is the hub running and on the same network?")
                }
            }
        }
    }

    private fun reveal() {
        stopDiscovery()
        web.alpha = 0f
        web.visibility = View.VISIBLE
        web.animate().alpha(1f).setDuration(320).start()
        connect.animate().alpha(0f).translationY(-dp(24).toFloat()).setDuration(320).withEndAction {
            connect.visibility = View.GONE
            connect.translationY = 0f
        }.start()
    }

    private fun showConnect(message: String) {
        current = null
        web.stopLoading()
        web.visibility = View.INVISIBLE
        connect.alpha = 0f
        connect.visibility = View.VISIBLE
        connect.animate().alpha(1f).setDuration(250).start()
        status.text = message
        spinner.visibility = View.GONE
        if (discovery == null) startDiscovery()
        status.text = message
    }

    // ---------- Connect screen ----------

    private fun buildConnectScreen(): LinearLayout {
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22), dp(28), dp(22), dp(22))
        }
        val hero = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22), dp(26), dp(22), dp(24))
            background = GradientDrawable(GradientDrawable.Orientation.TL_BR, intArrayOf(BRAND_DARK, BRAND, BRAND_END))
                .apply { cornerRadius = dp(22).toFloat() }
            addView(ImageView(context).apply {
                setImageResource(R.mipmap.ic_launcher)
                contentDescription = "Meridian Workspace logo"
            }, LinearLayout.LayoutParams(dp(60), dp(60)).apply { bottomMargin = dp(14) })
            addView(text("MERIDIAN DYNAMICS", 12f, GOLD, bold = true, spacing = .12f))
            addView(text("Secure Workspace", 30f, Color.WHITE, bold = true).apply { setPadding(0, dp(6), 0, dp(6)) })
            addView(text("IT, HR, Sales and Corvane Logistics on one encrypted hub. TLS 1.3, a fresh ECDH " +
                "session key per sign-in, and AES-GCM per trust level.", 15f, 0xFFE9E4F7.toInt()))
        }
        column.addView(hero)

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(18))
            background = GradientDrawable().apply {
                cornerRadius = dp(18).toFloat(); setColor(Color.WHITE); setStroke(dp(1), LINE)
            }
        }
        val row = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        spinner = ProgressBar(this).apply { isIndeterminate = true }
        row.addView(spinner, LinearLayout.LayoutParams(dp(22), dp(22)).apply { marginEnd = dp(12) })
        status = text("", 15f, INK)
        row.addView(status, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        card.addView(row)
        hubList = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(0, dp(8), 0, 0) }
        card.addView(hubList)
        card.addView(link("Enter an address instead") { manual.visibility = View.VISIBLE })
        manual = buildManual().apply { visibility = View.GONE }
        card.addView(manual)
        column.addView(card, LinearLayout.LayoutParams(MATCH, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(16) })
        column.addView(text("The workspace is the same app as on the PC and the Raspberry Pi.", 12f, MUTED)
            .apply { setPadding(dp(4), dp(14), dp(4), 0) })

        val scroll = ScrollView(this).apply { isFillViewport = true; addView(column) }
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(PAPER)
            addView(scroll, LinearLayout.LayoutParams(MATCH, MATCH))
        }
    }

    private fun buildManual() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(0, dp(10), 0, 0)
        val address = field("Hub address, e.g. 192.168.1.20", prefs.getString("manual.address", ""))
        val pin = field("Hub key pin (44 characters ending in =)", prefs.getString("manual.pin", ""))
        addView(address)
        addView(pin)
        addView(primary("Connect") {
            val (host, port) = address.text.toString().trim().let { value ->
                val parts = value.split(':')
                parts[0] to (parts.getOrNull(1)?.toIntOrNull() ?: DEFAULT_PORT)
            }
            val key = pin.text.toString().trim()
            if (host.isEmpty() || !PIN_PATTERN.matches(key)) {
                status.text = "Enter the hub address and the 44-character key pin that the hub printed."
                return@primary
            }
            prefs.edit().putString("manual.address", address.text.toString().trim()).putString("manual.pin", key).apply()
            choose(Hub(host, host, port, key))
        })
    }

    private fun renderHubs() {
        hubList.removeAllViews()
        found.values.forEachIndexed { index, hub ->
            val known = prefs.getString(hub.name, null)
            val item = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(12), dp(12), dp(12), dp(12))
                background = GradientDrawable().apply {
                    cornerRadius = dp(14).toFloat(); setColor(0xFFF7F5FC.toInt()); setStroke(dp(1), LINE)
                }
                isClickable = true
                setOnClickListener { choose(hub) }
                val badge = TextView(context).apply {
                    text = "HUB"; gravity = Gravity.CENTER; setTextColor(Color.WHITE); textSize = 11f
                    typeface = Typeface.DEFAULT_BOLD
                    background = GradientDrawable().apply { cornerRadius = dp(12).toFloat(); setColor(BRAND) }
                }
                addView(badge, LinearLayout.LayoutParams(dp(44), dp(44)).apply { marginEnd = dp(12) })
                val labels = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
                labels.addView(text(hub.name, 16f, INK, bold = true))
                labels.addView(text("${hub.address}:${hub.port} · " +
                    when (known) { hub.pin -> "trusted"; null -> "new, tap to check its key"; else -> "KEY CHANGED" },
                    13f, if (known != null && known != hub.pin) 0xFFB3261E.toInt() else MUTED))
                addView(labels, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                addView(text("→", 20f, BRAND, bold = true))
            }
            item.alpha = 0f
            item.translationY = dp(10).toFloat()
            hubList.addView(item, LinearLayout.LayoutParams(MATCH, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
            item.animate().alpha(1f).translationY(0f).setStartDelay(index * 60L).setDuration(260).start()
        }
    }

    // ---------- Small view helpers ----------

    private fun text(value: String, size: Float, color: Int, bold: Boolean = false, spacing: Float = 0f) =
        TextView(this).apply {
            text = value; textSize = size; setTextColor(color); letterSpacing = spacing
            if (bold) typeface = Typeface.DEFAULT_BOLD
        }

    private fun link(value: String, action: () -> Unit) = text(value, 14f, BRAND, bold = true).apply {
        setPadding(0, dp(14), 0, dp(4)); setOnClickListener { action() }
    }

    private fun field(hint: String, value: String?) = EditText(this).apply {
        this.hint = hint
        setText(value ?: "")
        isSingleLine = true
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
    }

    private fun primary(label: String, action: () -> Unit) = Button(this).apply {
        text = label
        isAllCaps = false
        setTextColor(Color.WHITE)
        background = GradientDrawable().apply { cornerRadius = dp(12).toFloat(); setColor(BRAND) }
        setOnClickListener { action() }
    }

    private fun dp(value: Int) =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics).toInt()

    companion object {
        private const val SERVICE_TYPE = "_meridian-hub._tcp"
        private const val DEFAULT_PORT = 55443
        private val PIN_PATTERN = Regex("[A-Za-z0-9+/]{43}=")
        private const val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
        private const val BRAND = 0xFF5142A6.toInt()
        private const val BRAND_DARK = 0xFF262450.toInt()
        private const val BRAND_END = 0xFF6450A0.toInt()
        private const val GOLD = 0xFFF8DFAC.toInt()
        private const val PAPER = 0xFFF5F4FA.toInt()
        private const val INK = 0xFF1B1A3A.toInt()
        private const val MUTED = 0xFF6B6886.toInt()
        private const val LINE = 0xFFE2DEF1.toInt()
    }
}
