package com.v2ray.ang.flydns

import android.content.Context
import com.v2ray.ang.core.CoreNativeManager
import com.v2ray.ang.core.CoreOutboundBuilder
import com.v2ray.ang.fmt.Hysteria2Fmt
import com.v2ray.ang.fmt.ShadowsocksFmt
import com.v2ray.ang.fmt.SocksFmt
import com.v2ray.ang.fmt.TrojanFmt
import com.v2ray.ang.fmt.VlessFmt
import com.v2ray.ang.fmt.VmessFmt
import com.v2ray.ang.fmt.WireguardFmt
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.dto.entities.ProfileItem
import java.util.Base64
import com.v2ray.ang.util.JsonUtil
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import org.json.JSONArray
import org.json.JSONObject

/** Same Android Xray library the VPN daemon runs, not a second JNI library. */
internal class XrayBridge(private val context: Context) : RealProbe.Backend {
    private var controller: CoreController? = null

    override fun invoke(request: String): String {
        val input = JSONObject(request)
        val payload = input.getJSONObject("payload")
        return try {
            val result = when (input.getString("method")) {
                "convertShareLinksToXrayJson" -> convert(payload.getString("text"))
                "runXray" -> {
                    check(controller == null)
                    CoreNativeManager.initCoreEnv(context)
                    val core = CoreNativeManager.newCoreController(object : CoreCallbackHandler {
                        override fun startup(): Long = 0
                        override fun shutdown(): Long = 0
                        override fun onEmitStatus(code: Long, message: String?): Long = 0
                    })
                    try {
                        core.startLoop(payload.getString("xrayJson"), 0)
                        check(core.isRunning)
                        controller = core
                    } catch (e: Exception) {
                        runCatching { core.stopLoop() }
                        throw e
                    }
                    JSONObject()
                }
                "stopXray" -> {
                    val core = controller
                    controller = null
                    core?.stopLoop()
                    JSONObject()
                }
                else -> error("Unsupported operation")
            }
            JSONObject().put("success", true).put("data", result).toString()
        } catch (_: Exception) {
            // Never send parser diagnostics back into app logs or status.
            JSONObject().put("success", false).put("error", "Core rejected the profile").toString()
        }
    }

    private fun convert(link: String): JSONObject {
        val profile = when (link.substringBefore("://")) {
            "vless" -> VlessFmt.parse(link)
            "vmess" -> VmessFmt.parseVmessStd(link)
            "ss" -> ShadowsocksFmt.parse(link)
            "trojan" -> TrojanFmt.parse(link)
            "hysteria2", "hy2" -> Hysteria2Fmt.parse(link)
            "socks" -> SocksFmt.parse(link)
            "wireguard" -> WireguardFmt.parse(link)
            else -> null
        } ?: error("Unsupported URI")
        // Disallow alternate connections and unsafe authority overrides, including via JSON extras.
        require(profile.insecure != true && profile.xhttpExtra.isNullOrEmpty() &&
            profile.browserDialerMode.isNullOrEmpty() && profile.echConfigList.isNullOrEmpty() &&
            profile.portHopping.isNullOrEmpty() && profile.finalMask.isNullOrEmpty())
        profile.muxEnabled = false
        if (profile.configType == EConfigType.WIREGUARD) guardWireGuard(profile)
        val value = CoreOutboundBuilder.convert(profile, preserveHost = true) ?: error("Unsupported profile")
        val outbound = JSONObject(JsonUtil.toJson(value))
        val stream = outbound.optJSONObject("streamSettings")
        for (name in listOf("tlsSettings", "realitySettings")) {
            val tls = stream?.optJSONObject(name)
            check(tls?.optBoolean("allowInsecure") != true)
            tls?.remove("allowInsecure")
        }
        return JSONObject().put("outbounds", JSONArray().put(outbound))
    }

    private fun guardWireGuard(profile: ProfileItem) {
        fun validKey(value: String?): Boolean = value != null &&
            value.matches(Regex("[A-Za-z0-9+/]{43}=?")) && Base64.getDecoder().decode(value).size == 32
        require(validKey(profile.secretKey) && validKey(profile.publicKey))
        require(profile.preSharedKey.isNullOrBlank() || validKey(profile.preSharedKey))
        profile.mtu?.let { require(it in 576..1500) }
        val reserved = profile.reserved.orEmpty().split(',').filter(String::isNotBlank)
        require(reserved.isEmpty() || reserved.size == 3 && reserved.all { entry -> entry.toIntOrNull()?.let { it in 0..255 } == true })
        val local = profile.localAddress.orEmpty().split(',').map(String::trim).filter(String::isNotEmpty)
        require(local.size in 1..2 && local.all { cidr ->
            val addr = cidr.substringBefore('/')
            val prefix = cidr.substringAfter('/', "").toIntOrNull()
            val literal = addr.matches(Regex("[0-9.]+")) || addr.contains(':') && addr.matches(Regex("(?i)[0-9a-f:.]+"))
            literal && prefix != null && if (addr.contains(':')) prefix in 1..128 else prefix in 1..32
        })
        // Public profiles cannot choose separate DNS destinations. Use trusted application defaults.
        profile.remoteDNS = null
    }

}
