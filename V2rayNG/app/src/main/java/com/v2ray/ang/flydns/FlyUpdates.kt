package com.v2ray.ang.flydns

import java.io.ByteArrayOutputStream
import java.net.Proxy
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal object FlyUpdates {
    private const val BUNDLED_XRAY = "v26.12.22"
    private val supportedVersion = Regex("v?[0-9]{1,4}\\.[0-9]{1,3}\\.[0-9]{1,3}")

    private fun latest(repo: String): String {
        val connection = URL("https://api.github.com/repos/$repo/releases/latest")
            .openConnection(Proxy.NO_PROXY) as HttpsURLConnection
        try {
            connection.connectTimeout = 3000
            connection.readTimeout = 3500
            connection.instanceFollowRedirects = false
            connection.setRequestProperty("Accept", "application/vnd.github+json")
            connection.setRequestProperty("User-Agent", "FlyDNS/1.0")
            check(connection.responseCode == 200)
            val bytes = connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    check(output.size() + n <= 256_000)
                    output.write(buffer, 0, n)
                }
                output.toByteArray()
            }
            return JSONObject(bytes.toString(Charsets.UTF_8)).getString("tag_name").also {
                require(supportedVersion.matches(it))
            }
        } finally { connection.disconnect() }
    }

    suspend fun coreStatus(): String = withContext(Dispatchers.IO) {
        val xray = runCatching { latest("XTLS/Xray-core") }.getOrNull()
        val v2fly = runCatching { latest("v2fly/v2ray-core") }.getOrNull()
        val upstream = runCatching { latest("2dust/v2rayNG") }.getOrNull()
        buildString {
            append("Bundled Xray $BUNDLED_XRAY. ")
            when {
                xray == null -> append("Can't reach GitHub to check Xray. ")
                xray == BUNDLED_XRAY -> append("Bundled Xray matches the latest stable release. ")
                else -> append("GitHub lists Xray $xray. Core changes require a signed Fly DNS update. ")
            }
            if (v2fly != null) append("Latest stable V2Fly: $v2fly (not installed). ")
            if (upstream != null) append("Stable v2rayNG: $upstream. Fork base: 2.4.9.")
        }
    }
}
