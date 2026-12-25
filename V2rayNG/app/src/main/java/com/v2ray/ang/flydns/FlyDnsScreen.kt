package com.v2ray.ang.flydns

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp

@Composable
internal fun FlyDnsScreen(model: FinderModel, openSettings: () -> Unit, openProfiles: () -> Unit, hasExistingVpn: Boolean) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var choices by rememberSaveable { mutableStateOf("") }
    val tabs = listOf("Find and connect", "Just find", "Settings")
    Column(modifier = Modifier.fillMaxWidth().safeDrawingPadding()) {
        PrimaryScrollableTabRow(selectedTabIndex = tab, edgePadding = 10.dp) {
            tabs.forEachIndexed { i, name ->
                Tab(selected = tab == i, onClick = { tab = i }, text = { Text(name) })
            }
        }
        Column(
            modifier = Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(13.dp),
        ) {
            val shape = RoundedCornerShape(24.dp)
            Box(Modifier.fillMaxWidth().background(Brush.linearGradient(listOf(Color(0xff14283d), Color(0xff173934))), shape).padding(21.dp)) {
                Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
                    Text("FLY DNS", style = MaterialTheme.typography.labelLarge, color = Color(0xff99f2d1))
                    Text(if (tab == 0) "Find a way through" else if (tab == 1) "Find a working link" else "Make it yours",
                        modifier = Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineMedium, color = Color(0xfff1f8fb))
                    Text(if (tab == 0) "Test a public endpoint, then connect through Android’s VPN." else if (tab == 1)
                        "Copy the first link that passes. This tab never starts a VPN."
                        else "Tune DNS and network behavior, and see which core is installed.",
                        style = MaterialTheme.typography.bodyMedium, color = Color(0xffc8e0e6))
                }
            }
            if (tab == 2) {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("VPN and DNS", modifier = Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium)
                        Text("Open DNS, per-app routing, LAN bypass, and core options. LAN proxy sharing is off by default.")
                        Button(onClick = openSettings, modifier = Modifier.heightIn(min = 48.dp)) { Text("Open VPN and DNS settings") }
                        OutlinedButton(onClick = openProfiles, modifier = Modifier.heightIn(min = 48.dp)) { Text("Manage manual profiles") }
                    }
                }
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Core updates", modifier = Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium)
                        Text(model.updateStatus, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    }
                }
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(onClick = { choices = "protocol" }, enabled = !model.working && !model.connecting,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                        Text("Protocol: ${model.protocol.ifEmpty { "Automatic" }}")
                    }
                    OutlinedButton(onClick = { choices = "country" }, enabled = model.inventory != null && !model.working && !model.connecting,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                        Text("Endpoint country: ${if (model.country.isEmpty()) "Automatic" else Geo.label(model.country)}")
                    }
                    if (model.protocol == "WireGuard") Text("Single-peer WireGuard via Xray. Public profiles may share keys; use a personal profile for privacy.", style = MaterialTheme.typography.bodySmall)
                    val inventory = model.inventory
                    TextButton(onClick = { choices = "sources" }, enabled = inventory != null,
                        modifier = Modifier.heightIn(min = 48.dp)) {
                        Text(if (inventory == null) "View public sources" else "View sources · ${inventory.feeds} of ${inventory.totalFeeds} loaded")
                    }
                }
                val available = model.inventory?.paths?.isNotEmpty() == true
                val disconnect = tab == 0 && (model.vpnActive || hasExistingVpn)
                Button(
                    onClick = { when { model.working -> model.cancelSearch(); disconnect -> model.disconnect(); else -> model.find(tab == 0) } },
                    enabled = !model.connecting && (model.working || available || disconnect),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 54.dp),
                ) {
                    Text(when { model.working -> "Cancel"; disconnect -> "Disconnect VPN"; tab == 0 -> "Find and connect"; else -> "Find and copy" })
                }
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(17.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(model.status, style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                        Text(model.detail, style = MaterialTheme.typography.bodyMedium)
                        if (model.working || model.connecting) LinearProgressIndicator(Modifier.fillMaxWidth())
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                    TextButton(onClick = { model.refresh() }, enabled = !model.working && !model.connecting,
                        modifier = Modifier.heightIn(min = 48.dp)) { Text("Refresh sources") }
                }
                Text("Endpoint country is not exit country. IP country data: DB-IP.com.", style = MaterialTheme.typography.bodySmall)
                Text("Public links can stop working or log traffic. Avoid using them for sensitive activity.", style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.height(14.dp))
        }
    }
    if (choices.isNotEmpty()) {
        val mode = choices
        AlertDialog(
            onDismissRequest = { choices = "" },
            title = { Text(when (mode) { "country" -> "Choose endpoint country"; "protocol" -> "Choose protocol"; else -> "Public sources" }) },
            text = {
                Column(Modifier.heightIn(max = 430.dp).verticalScroll(rememberScrollState())) {
                    if (mode == "sources") {
                        model.inventory?.sources.orEmpty().forEach { source ->
                            val n = if (model.protocol.isEmpty()) source.listed.values.sum() else source.listed[model.protocol] ?: 0
                            if (!source.fetched || n > 0 || model.protocol.isEmpty()) {
                                Text(source.url.substringAfter("raw.githubusercontent.com/").split('/').take(2).joinToString("/"),
                                    modifier = Modifier.padding(top = 12.dp), style = MaterialTheme.typography.titleSmall)
                                Text(source.url.substringAfterLast('/') + if (source.fetched) " · $n listed links" else " · Could not load")
                            }
                        }
                        if (model.protocol.isNotEmpty() && model.inventory?.sources.orEmpty().none { !it.fetched || (it.listed[model.protocol] ?: 0) > 0 }) {
                            Text("No loaded source currently lists ${model.protocol}.")
                        }
                    } else {
                        val values = if (mode == "country") listOf("") + model.countries else model.protocols
                        for (value in values) {
                            val selected = value == if (mode == "country") model.country else model.protocol
                            val label = if (value.isEmpty()) "Automatic" else if (mode == "country") Geo.label(value) else value
                            TextButton(onClick = {
                                if (mode == "country") model.selectCountry(value) else model.selectProtocol(value)
                                choices = ""
                            }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                                Text(label + if (selected) " (selected)" else "")
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { choices = "" }) { Text("Close") } },
        )
    }
}
