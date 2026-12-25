package com.v2ray.ang.flydns

import android.app.Application
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.ResultReceiver
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.v2ray.ang.core.LauncherManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.service.CoreVpnService
import java.util.UUID
import kotlin.concurrent.thread
import kotlinx.coroutines.launch

internal class FinderModel(app: Application) : AndroidViewModel(app) {
    private val ui = Handler(Looper.getMainLooper())
    private var worker: Thread? = null
    private var scanner: Scan? = null
    private var previous = ""
    private var pending: Scan.Hit? = null
    private var session: String? = null
    private val timing = app.getSharedPreferences("fly_timings", Context.MODE_PRIVATE)
    private var closed = false
    var inventory by mutableStateOf<Scan.Inventory?>(null)
        private set
    var country by mutableStateOf("")
        private set
    var protocol by mutableStateOf("")
        private set
    var status by mutableStateOf("Ready to load sources")
        private set
    var detail by mutableStateOf("Pick a country and protocol, or leave both on Automatic.")
        private set
    var working by mutableStateOf(false)
        private set
    var connecting by mutableStateOf(false)
        private set
    var vpnActive by mutableStateOf(false)
        private set
    var needsConsent by mutableStateOf(false)
        private set
    var updateStatus by mutableStateOf("Checking GitHub for core releases…")
        private set
    val countries get() = inventory?.countriesFor(protocol).orEmpty()
    val protocols = listOf("", "VLESS", "VMess", "Shadowsocks", "Trojan", "Hysteria2", "SOCKS", "WireGuard")

    init {
        refresh()
        viewModelScope.launch { updateStatus = FlyUpdates.coreStatus() }
    }

    fun selectCountry(value: String) { if (!working && !connecting) country = value }
    fun selectProtocol(value: String) {
        if (working || connecting) return
        protocol = value
        if (country !in countries) country = ""
    }

    fun refresh() {
        if (working || connecting) return
        val scan = Scan(getApplication())
        scanner = scan
        working = true
        status = "Loading public sources"
        detail = "Country lookup does not connect to proxy servers."
        worker = thread(name = "fly-discover") {
            val result = runCatching {
                scan.discover { loaded, total, locating -> ui.post {
                    if (scanner !== scan || scan.stopped || closed) return@post
                    detail = if (locating) "Resolving hostnames and looking up IP countries on this device."
                    else "$loaded of $total sources loaded."
                } }
            }.getOrNull()
            ui.post {
                if (scanner !== scan || closed) return@post
                clearWorker()
                if (scan.stopped) {
                    status = "Loading stopped"
                    detail = "Refresh sources to try again."
                } else if (result == null) {
                    status = "Sources could not be loaded"
                    detail = "Check GitHub access and try again."
                } else {
                    inventory = result
                    if (country !in countries) country = ""
                    status = if (result.paths.isEmpty()) "No usable addresses" else "Ready to search"
                    detail = "${result.feeds} of ${result.totalFeeds} sources loaded. ${result.countries.size} endpoint countries." +
                        if (result.dnsNotResolved == 0) "" else " ${result.dnsNotResolved} hostnames did not resolve."
                }
            }
        }
    }

    fun find(connect: Boolean) {
        if (working || connecting || connect && vpnActive) return
        if (connect && !SettingsManager.isVpnMode()) {
            status = "VPN mode is required"
            detail = "In Settings, set the connection mode to VPN, then try again."
            return
        }
        val list = inventory ?: return
        val scan = Scan(getApplication())
        val filter = country
        val family = protocol
        val last = previous
        val times = timing.all.mapNotNull { (key, value) ->
            val saved = value as? Long ?: return@mapNotNull null
            val age = System.currentTimeMillis() - (saved ushr 16)
            if (age !in 0L..604_800_000L) null else key to (saved and 65535).toInt()
        }.toMap()
        scanner = scan
        working = true
        status = "Finding a working connection"
        detail = "Only a certificate-verified HTTPS 204 counts."
        worker = thread(name = "fly-find") {
            val result = scan.run(list, filter, family, last, times) { tested, code, failure ->
                ui.post {
                    if (scanner === scan && !scan.stopped && !closed) {
                        detail = "${Geo.label(code)} · $tested paths checked" + if (failure == null) "" else " · $failure"
                    }
                }
            }
            ui.post {
                if (scanner !== scan || closed) return@post
                clearWorker()
                if (result.cancelled || scan.stopped) {
                    status = "Search stopped"
                    detail = "No link was copied or connected."
                } else if (result.problem) {
                    status = "Check could not run"
                    detail = "No link was copied or connected."
                } else if (result.hit == null) {
                    status = "No working link found"
                    detail = "${result.checked} paths tested. Try Automatic or refresh sources."
                } else {
                    val hit = result.hit
                    if (hit.country.isNotEmpty()) {
                        val ms = RegionOrder.updatedTime(times[hit.country] ?: 0, hit.ms).coerceAtMost(65535)
                        timing.edit().putLong(hit.country, (System.currentTimeMillis() shl 16) or ms.toLong()).apply()
                    }
                    previous = hit.candidate.key
                    detail = "${Geo.label(hit.country)} · ${hit.candidate.family()} · ${hit.ms} ms · HTTP 204"
                    if (connect) {
                        pending = hit
                        connecting = true
                        needsConsent = true
                        status = "Working link found. Starting VPN…"
                    } else {
                        val app = getApplication<Application>()
                        status = if (runCatching {
                            val clip = ClipData.newPlainText("Working proxy link", hit.candidate.uri)
                            clip.description.extras = PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
                            app.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
                            true
                        }.getOrDefault(false)) "Working link copied" else "Working link found, but not copied"
                    }
                }
            }
        }
    }

    fun permissionRequested() { needsConsent = false }

    fun outcomeOfConsent(allowed: Boolean) {
        needsConsent = false
        val hit = pending ?: return
        pending = null
        if (!allowed) {
            connecting = false
            status = "VPN permission declined"
            return
        }
        val app = getApplication<Application>()
        val id = UUID.randomUUID().toString()
        session = id
        val receiver = object : ResultReceiver(ui) {
            override fun onReceiveResult(code: Int, data: Bundle?) {
                if (closed || session != id) return
                connecting = false
                when (code) {
                    FlyVpnRequest.VERIFIED -> { vpnActive = true; status = "VPN on. Proxy verified." }
                    FlyVpnRequest.FAILED -> {
                        session = null
                        vpnActive = false
                        status = "VPN could not verify the connection"
                        detail = "The connection was stopped. Try another endpoint."
                    }
                    FlyVpnRequest.STOPPED -> { session = null; vpnActive = false; status = "VPN disconnected" }
                }
            }
        }
        try {
            SettingsManager.refreshRuntimeSocksPort()
            val request = FlyVpnRequest(id, "Fly DNS · ${Geo.label(hit.country)}", hit.outbound, receiver)
            ContextCompat.startForegroundService(app, request.attach(Intent(app, CoreVpnService::class.java)))
            ui.postDelayed({
                if (session == id && connecting) {
                    app.stopService(Intent(app, CoreVpnService::class.java))
                    connecting = false
                    session = null
                    status = "VPN startup timed out"
                    detail = "The connection was stopped."
                }
            }, 15_000L)
        } catch (_: Exception) {
            connecting = false
            session = null
            status = "Android did not start the VPN"
        }
    }

    fun cancelSearch() {
        scanner?.cancel()
        worker?.interrupt()
        if (working) status = "Stopping search…"
    }

    fun disconnect() {
        LauncherManager.stopService(getApplication())
    }

    private fun clearWorker() { scanner = null; worker = null; working = false }
    override fun onCleared() { closed = true; cancelSearch(); super.onCleared() }
}
