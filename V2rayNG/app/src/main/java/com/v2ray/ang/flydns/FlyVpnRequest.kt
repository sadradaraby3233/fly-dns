package com.v2ray.ang.flydns

import android.content.Intent
import android.os.Build
import android.os.ResultReceiver
import java.net.InetAddress
import org.json.JSONObject

/** Private in-memory handoff to the stock VPN service. No URI is stored in MMKV or saved state. */
internal data class FlyVpnRequest(val token: String, val label: String, val outbound: String, val result: ResultReceiver) {
    fun attach(intent: Intent): Intent = intent.setAction(ACTION)
        .putExtra("fly.token", token).putExtra("fly.label", label)
        .putExtra("fly.outbound", outbound).putExtra("fly.result", result)

    companion object {
        const val ACTION = "app.flydns.android.FIND_CONNECT"
        const val VERIFIED = 1
        const val FAILED = 2
        const val STOPPED = 3

        fun read(intent: Intent): FlyVpnRequest? {
            if (intent.action != ACTION) return null
            val token = intent.getStringExtra("fly.token")?.takeIf { it.matches(Regex("[0-9a-f-]{36}")) } ?: return null
            val label = intent.getStringExtra("fly.label")?.take(90) ?: return null
            val json = intent.getStringExtra("fly.outbound")?.takeIf { it.length <= 12_000 } ?: return null
            val result = if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra("fly.result", ResultReceiver::class.java)
                else @Suppress("DEPRECATION") intent.getParcelableExtra<ResultReceiver>("fly.result")
            try {
                val config = JSONObject(json)
                require(config.getString("tag") == "candidate")
                require(config.getString("protocol") in setOf("vless", "vmess", "shadowsocks", "trojan", "hysteria", "socks", "wireguard"))
                val dial = config.getJSONObject("settings")
                val endpoint = if (config.getString("protocol") == "wireguard") dial.getJSONArray("peers").getJSONObject(0).getString("endpoint") else null
                val host = if (endpoint == null) dial.getString("address") else endpoint.substringBeforeLast(':').removeSurrounding("[", "]")
                val port = if (endpoint == null) dial.getInt("port") else endpoint.substringAfterLast(':').toInt()
                require(port in 1..65535 && (host.matches(Regex("[0-9.]+")) || host.matches(Regex("(?i)[0-9a-f:.]+")) && host.contains(':')))
                require(Candidate.publicAddress(InetAddress.getByName(host)))
            } catch (_: Exception) {
                result?.send(FAILED, null)
                return null
            }
            return result?.let { FlyVpnRequest(token, label, json, it) }
        }
    }
}
