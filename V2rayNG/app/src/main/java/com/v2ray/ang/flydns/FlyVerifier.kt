package com.v2ray.ang.flydns

/** Verifies the app's authenticated loopback inbound; intentionally has no direct network path. */
internal class FlyVerifier {
    private val probe = RealProbe { error("No second Xray instance") }
    fun verifies(port: Int, password: String): Boolean = probe.checkRunning(port, password).works()
    fun cancel() = probe.cancel()
}
