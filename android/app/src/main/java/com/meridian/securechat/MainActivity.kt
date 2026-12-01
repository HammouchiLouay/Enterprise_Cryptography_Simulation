package com.meridian.securechat

import android.app.Activity
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import com.meridian.securechat.core.HubClient
import com.meridian.securechat.core.Json
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter
import java.time.ZoneId
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Meridian Secure Chat for Android: signs in to an Enterprise Simulator hub on the LAN and chats on
 * the same encrypted routes as the PC browser and the Raspberry Pi client (see PROTOCOL.md).
 * All network and crypto work runs on one background thread; the UI is built in code.
 */
class MainActivity : Activity() {
    private val worker: ExecutorService = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private var client: HubClient? = null
    private var routes: List<Map<String, Any?>> = emptyList()
    private var current: Map<String, Any?>? = null
    private var lastShown: String? = null
    private var messageList: LinearLayout? = null
    private var messageScroll: ScrollView? = null
    private var statusLine: TextView? = null

    private val poll = object : Runnable {
        override fun run() {
            refresh()
            main.postDelayed(this, POLL_MILLIS)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        showLogin(null)
    }

    override fun onDestroy() {
        main.removeCallbacks(poll)
        val active = client
        client = null
        worker.execute { runCatching { active?.logout() } }
        worker.shutdown()
        super.onDestroy()
    }

    // ---------- Sign-in screen ----------

    private fun showLogin(message: String?) {
        main.removeCallbacks(poll)
        client = null
        val prefs = getSharedPreferences("hub", Context.MODE_PRIVATE)
        val root = column(padding = 24)
        root.addView(label("Meridian Secure Chat", 26f, bold = true, color = INK))
        root.addView(label("Connect to the Enterprise Simulator hub on your network. TLS 1.3, pinned " +
            "certificate, ECDH P-256 session key and AES-GCM on every route.", 14f, color = MUTED), spaced(8, 20))

        val hub = field("Hub address, e.g. 192.168.1.20:55443", prefs.getString("hub", ""))
        val pin = field("Hub certificate SHA-256 fingerprint", prefs.getString("pin", ""))
        pin.setTypeface(Typeface.MONOSPACE)
        pin.textSize = 13f
        val email = field("Work email", prefs.getString("email", ""))
        email.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
        val password = field("Password", "")
        password.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        val partner = CheckBox(this).apply {
            text = "I work for Corvane Logistics (sign in through their SAML 2.0 identity provider)"
            isChecked = prefs.getBoolean("partner", false)
        }
        val status = label(message ?: "", 14f, color = ERROR)
        val connect = Button(this).apply { text = "Sign in" }
        for (view in listOf(hub, pin, email, password, partner, status, connect)) root.addView(view, spaced(0, 10))
        root.addView(label("The hub prints its fingerprint when it starts (Start_Enterprise_Hub.bat or " +
            "start_pi_hub.sh). Worker passwords come from --show-accounts.", 12f, color = MUTED), spaced(12, 0))

        password.setOnEditorActionListener { _, action, _ ->
            if (action == EditorInfo.IME_ACTION_DONE) connect.performClick()
            false
        }
        connect.setOnClickListener {
            prefs.edit().putString("hub", hub.text.toString().trim()).putString("pin", pin.text.toString().trim())
                .putString("email", email.text.toString().trim()).putBoolean("partner", partner.isChecked).apply()
            connect.isEnabled = false
            status.setTextColor(MUTED)
            status.text = if (partner.isChecked) "Signing in through Corvane Logistics (SAML 2.0)…" else "Signing in…"
            val address = hub.text.toString().trim()
            val pinText = pin.text.toString()
            val user = email.text.toString().trim()
            val secret = password.text.toString()
            val saml = partner.isChecked
            worker.execute {
                try {
                    val host = address.substringBefore(':')
                    val port = address.substringAfter(':', "55443").toIntOrNull() ?: 55443
                    require(host.isNotEmpty()) { "Enter the hub address." }
                    val hubClient = HubClient(host, port, pinText)
                    if (saml) hubClient.loginPartner(user, secret) else hubClient.login(user, secret)
                    main.post {
                        client = hubClient
                        showChat()
                    }
                } catch (e: Exception) {
                    main.post {
                        connect.isEnabled = true
                        status.setTextColor(ERROR)
                        status.text = describe(e)
                    }
                }
            }
        }
        setContentView(ScrollView(this).apply { addView(root) })
    }

    // ---------- Chat screen ----------

    private fun showChat() {
        val hub = client ?: return
        routes = hub.chatRoutes()
        current = routes.firstOrNull()
        lastShown = null
        val user = hub.user()
        val workspace = hub.workspace()
        val partner = workspace == "partner"

        val root = column(padding = 16)
        val header = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        header.addView(avatar(user, 44))
        val who = column(padding = 0)
        who.addView(label(Json.string(user, "name") ?: "", 17f, bold = true, color = INK))
        who.addView(label("${Json.string(user, "title")} · ${WORKSPACES[workspace]}", 13f, color = MUTED))
        who.addView(label(if (hub.session()["method"] == "saml") "Federated via SAML 2.0 · Corvane Logistics"
            else "Meridian SSO", 12f, color = ACCENT))
        header.addView(who, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(12) })
        val signOut = Button(this).apply { text = "Sign out" }
        header.addView(signOut)
        root.addView(header)

        val channels = Spinner(this)
        channels.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, routes.map { channelName(it) })
        root.addView(channels, spaced(14, 4))
        val level = label("", 12f, color = MUTED)
        root.addView(level)

        val scroll = ScrollView(this)
        val list = column(padding = 4)
        scroll.addView(list)
        root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f).apply { topMargin = dp(8) })
        messageList = list
        messageScroll = scroll

        val confirm = CheckBox(this).apply { text = "I confirm this message can leave the enterprise" }
        root.addView(confirm)
        val inputRow = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        val input = EditText(this).apply {
            hint = "Message"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
            maxLines = 4
        }
        val send = Button(this).apply { text = "Send" }
        inputRow.addView(input, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        inputRow.addView(send)
        root.addView(inputRow)
        val status = label("", 12f, color = ERROR)
        statusLine = status
        root.addView(status)

        fun select(route: Map<String, Any?>) {
            current = route
            lastShown = null
            list.removeAllViews()
            val n = Json.integer(route, "level")
            level.text = LEVELS[n]
            level.setTextColor(LEVEL_COLORS[n] ?: MUTED)
            confirm.visibility = if (n == 3 && !partner) View.VISIBLE else View.GONE
            confirm.isChecked = false
            refresh()
        }
        channels.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) = select(routes[position])
            override fun onNothingSelected(parent: AdapterView<*>?) = Unit
        }
        current?.let { select(it) }

        send.setOnClickListener {
            val route = current ?: return@setOnClickListener
            val text = input.text.toString().trim()
            if (text.isEmpty()) return@setOnClickListener
            val needsConfirm = Json.integer(route, "level") == 3 && !partner
            if (needsConfirm && !confirm.isChecked) {
                Toast.makeText(this, "Confirm that this message may leave the enterprise.", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            send.isEnabled = false
            worker.execute {
                try {
                    hub.send(route, text, needsConfirm)
                    main.post {
                        input.text.clear()
                        confirm.isChecked = false
                        send.isEnabled = true
                        refresh()
                    }
                } catch (e: Exception) {
                    main.post {
                        send.isEnabled = true
                        handleError(e)
                    }
                }
            }
        }
        signOut.setOnClickListener {
            main.removeCallbacks(poll)
            worker.execute { runCatching { hub.logout() } }
            showLogin(null)
        }
        setContentView(root)
        main.removeCallbacks(poll)
        main.postDelayed(poll, POLL_MILLIS)
    }

    private fun refresh() {
        val hub = client ?: return
        val route = current ?: return
        worker.execute {
            try {
                val messages = hub.read(route).map { Json.`object`(it) }
                main.post { if (route === current && hub === client) render(hub, messages) }
            } catch (e: Exception) {
                main.post { if (hub === client) handleError(e) }
            }
        }
    }

    private fun render(hub: HubClient, messages: List<Map<String, Any?>>) {
        statusLine?.text = ""
        val latest = messages.lastOrNull()?.get("id") as String?
        if (latest != null && latest == lastShown) return
        lastShown = latest
        val list = messageList ?: return
        list.removeAllViews()
        if (messages.isEmpty()) list.addView(label("No messages yet.", 14f, color = MUTED), spaced(12, 0))
        val me = Json.string(hub.user(), "email")
        for (message in messages) {
            val authorEmail = message["author"] as String?
            val author = hub.person(authorEmail)
            val sender = message["sender"] as String? ?: ""
            val mine = if (authorEmail != null) authorEmail == me else sender == hub.workspace()
            list.addView(bubble(author, sender, message, mine), spaced(6, 0))
        }
        messageScroll?.post { messageScroll?.fullScroll(View.FOCUS_DOWN) }
    }

    private fun handleError(e: Exception) {
        if (e is HubClient.HubException && e.status == 401) {
            showLogin("Your session ended. Sign in again.")
        } else {
            statusLine?.text = describe(e)
        }
    }

    // ---------- Views ----------

    private fun bubble(author: Map<String, Any?>?, sender: String, message: Map<String, Any?>, mine: Boolean): View {
        val name = author?.let { Json.string(it, "name") } ?: WORKSPACES[sender] ?: sender
        val row = LinearLayout(this).apply {
            gravity = (if (mine) Gravity.END else Gravity.START) or Gravity.BOTTOM
        }
        val face = avatar(author ?: mapOf("name" to name, "email" to sender), 34)
        val box = column(padding = 10).apply {
            background = GradientDrawable().apply {
                cornerRadius = dp(14).toFloat()
                setColor(if (mine) TINT else Color.WHITE)
                setStroke(dp(1), LINE)
            }
        }
        box.addView(label("$name · ${WORKSPACES[sender] ?: sender} · ${time(message["created"] as String?)}", 11f,
            bold = true, color = MUTED))
        box.addView(label(message["message"] as String? ?: "", 15f, color = INK))
        val boxParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        if (mine) {
            boxParams.marginStart = dp(40)
            boxParams.marginEnd = dp(8)
            row.addView(box, boxParams)
            row.addView(face)
        } else {
            boxParams.marginStart = dp(8)
            boxParams.marginEnd = dp(40)
            row.addView(face)
            row.addView(box, boxParams)
        }
        return row
    }

    /** Initials on a colour derived from the email, the same rule as the web UI. */
    private fun avatar(person: Map<String, Any?>, size: Int): TextView {
        val name = person["name"] as String? ?: "?"
        val key = person["email"] as String? ?: name
        var hash = 7L
        key.codePoints().forEach { hash = (hash * 31 + it) and 0xffffffffL }
        val hue = (hash % 360).toFloat()
        val parts = name.trim().split(Regex("\\s+"))
        val initials = (person["initials"] as String?)
            ?: (parts.first().take(1) + (if (parts.size > 1) parts.last().take(1) else "")).uppercase()
        return TextView(this).apply {
            text = initials
            gravity = Gravity.CENTER
            setTextSize(TypedValue.COMPLEX_UNIT_PX, dp(size) * 0.38f)
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.HSVToColor(floatArrayOf(hue, 0.55f, 0.35f)))
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.HSVToColor(floatArrayOf(hue, 0.18f, 0.97f)))
            }
            layoutParams = LinearLayout.LayoutParams(dp(size), dp(size))
            contentDescription = name
        }
    }

    private fun column(padding: Int) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(padding), dp(padding), dp(padding), dp(padding))
    }

    private fun label(text: String, size: Float, bold: Boolean = false, color: Int = INK) = TextView(this).apply {
        this.text = text
        textSize = size
        setTextColor(color)
        if (bold) setTypeface(typeface, Typeface.BOLD)
    }

    private fun field(hint: String, value: String?) = EditText(this).apply {
        this.hint = hint
        setText(value ?: "")
        isSingleLine = true
    }

    private fun spaced(top: Int, bottom: Int) = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply {
        topMargin = dp(top)
        bottomMargin = dp(bottom)
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    private fun channelName(route: Map<String, Any?>): String {
        val peer = route["peer"] as String? ?: ""
        val level = Json.integer(route, "level")
        val name = if (level == 1) "Inside ${WORKSPACES[peer]}" else WORKSPACES[peer] ?: peer
        return "$name · Level $level"
    }

    private fun time(value: String?): String = try {
        OffsetDateTime.parse(value).atZoneSameInstant(ZoneId.systemDefault()).format(TIME_FORMAT)
    } catch (e: Exception) {
        ""
    }

    private fun describe(e: Exception): String = when {
        e is HubClient.HubException -> e.message ?: "The hub refused the request."
        e.message?.contains("pinned fingerprint") == true || e.cause?.message?.contains("pinned fingerprint") == true ->
            "The hub certificate does not match the fingerprint. Check it against the hub's start-up output."
        e is IllegalArgumentException -> e.message ?: "Check the hub address and fingerprint."
        else -> "Could not reach the hub: ${e.message ?: e.javaClass.simpleName}"
    }

    companion object {
        private const val POLL_MILLIS = 3000L
        private val TIME_FORMAT: DateTimeFormatter = DateTimeFormatter.ofPattern("d MMM HH:mm")
        private val WORKSPACES = mapOf("it" to "IT", "hr" to "HR", "sales" to "Sales", "partner" to "Corvane Logistics")
        private val LEVELS = mapOf(
            1 to "Level 1 · within department · AES-128-GCM",
            2 to "Level 2 · between departments · AES-256-GCM",
            3 to "Level 3 · external boundary · AES-256-GCM",
        )
        private val INK = Color.rgb(0x2b, 0x2a, 0x4a)
        private val MUTED = Color.rgb(0x6b, 0x6d, 0x86)
        private val ACCENT = Color.rgb(0x51, 0x42, 0xa6)
        private val ERROR = Color.rgb(0x97, 0x2e, 0x41)
        private val TINT = Color.rgb(0xf0, 0xee, 0xfb)
        private val LINE = Color.rgb(0xe2, 0xdf, 0xf2)
        private val LEVEL_COLORS = mapOf(1 to Color.rgb(0x24, 0x59, 0x42), 2 to Color.rgb(0x49, 0x34, 0x97),
            3 to Color.rgb(0x78, 0x3f, 0x1d))
    }
}
