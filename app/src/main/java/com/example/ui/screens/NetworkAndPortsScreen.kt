package com.example.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.db.DiscoveredHostEntity
import com.example.data.db.PortResultEntity
import com.example.ui.components.StatusPill
import com.example.ui.components.VantaPanelCard
import com.example.ui.theme.AmberWarn
import com.example.ui.theme.BloodRed
import com.example.ui.theme.BloodRedBright
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.TerminalGreen
import com.example.ui.theme.VantaCharcoal800
import com.example.ui.theme.VantaCharcoal900
import com.example.ui.viewmodel.VantaWorkbenchUiState

@Composable
fun NetworkAndPortsScreen(
  uiState: VantaWorkbenchUiState,
  hosts: List<DiscoveredHostEntity>,
  ports: List<PortResultEntity>,
  onCidrChange: (String) -> Unit,
  onStartNetworkScan: () -> Unit,
  onStopNetworkScan: () -> Unit,
  onClearHosts: () -> Unit,
  onPortTargetChange: (String) -> Unit,
  onCustomPortsChange: (String) -> Unit,
  onSelectPortPreset: (String) -> Unit,
  onStartPortScan: () -> Unit,
  onStopPortScan: () -> Unit,
  onClearPorts: () -> Unit,
  onQuickPortScanHost: (String) -> Unit,
) {
  var subTab by remember { mutableIntStateOf(0) }
  var portStateFilter by remember { mutableStateOf("ALL") }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .padding(horizontal = 16.dp),
  ) {
    Spacer(Modifier.height(8.dp))
    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
      val tabs = listOf("Network Scanner", "Port Scanner", "Interfaces & ARP")
      tabs.forEachIndexed { index, title ->
        SegmentedButton(
          selected = subTab == index,
          onClick = { subTab = index },
          shape = SegmentedButtonDefaults.itemShape(index = index, count = tabs.size),
          colors = SegmentedButtonDefaults.colors(
            activeContainerColor = BloodRed.copy(alpha = 0.25f),
            activeContentColor = BloodRedBright,
            inactiveContainerColor = VantaCharcoal800,
          ),
          modifier = Modifier.testTag("network_subtab_$index"),
        ) {
          Text(title, style = MaterialTheme.typography.labelSmall, maxLines = 1)
        }
      }
    }
    Spacer(Modifier.height(10.dp))

    when (subTab) {
      0 -> {
        LazyColumn(
          modifier = Modifier.fillMaxSize(),
          verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          item {
            VantaPanelCard(accentBorder = BloodRed.copy(alpha = 0.5f)) {
              Text("اكتشاف الأجهزة والشبكة المحلية (CIDR / IP)", style = MaterialTheme.typography.titleMedium)
              OutlinedTextField(
                value = uiState.cidrInput,
                onValueChange = onCidrChange,
                label = { Text("نطاق الشبكة (مثال 192.168.1.0/24 أو 127.0.0.1/30)") },
                singleLine = true,
                textStyle = MaterialTheme.typography.labelMedium,
                modifier = Modifier
                  .fillMaxWidth()
                  .testTag("cidr_input"),
              )
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                Button(
                  onClick = {
                    if (uiState.netScanProgress.isScanning) onStopNetworkScan() else onStartNetworkScan()
                  },
                  colors = ButtonDefaults.buttonColors(
                    containerColor = if (uiState.netScanProgress.isScanning) AmberWarn else BloodRed,
                  ),
                  modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .testTag("start_network_scan_btn"),
                ) {
                  Icon(
                    imageVector = if (uiState.netScanProgress.isScanning) Icons.Filled.Stop else Icons.Filled.Radar,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                  )
                  Spacer(Modifier.width(6.dp))
                  Text(if (uiState.netScanProgress.isScanning) "إيقاف الفحص" else "بدء فحص الشبكة")
                }
                IconButton(
                  onClick = onClearHosts,
                  modifier = Modifier
                    .size(48.dp)
                    .testTag("clear_hosts_btn"),
                ) {
                  Icon(Icons.Filled.Delete, contentDescription = "مسح الأجهزة", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                }
              }

              if (uiState.netScanProgress.isScanning) {
                val ratio = if (uiState.netScanProgress.total > 0) {
                  uiState.netScanProgress.scanned.toFloat() / uiState.netScanProgress.total.toFloat()
                } else 0f
                LinearProgressIndicator(
                  progress = { ratio },
                  modifier = Modifier.fillMaxWidth(),
                  color = BloodRedBright,
                  trackColor = VantaCharcoal900,
                )
                Text(
                  text = "فحص ${uiState.netScanProgress.scanned}/${uiState.netScanProgress.total} — ${uiState.netScanProgress.currentItem}",
                  style = MaterialTheme.typography.labelSmall,
                  color = CyberCyan,
                )
              }
              uiState.netScanProgress.error?.let { err ->
                Text(err, style = MaterialTheme.typography.bodyMedium, color = BloodRedBright)
              }
            }
          }

          if (hosts.isEmpty()) {
            item {
              VantaPanelCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                  Icon(Icons.Filled.Lan, contentDescription = null, tint = CyberCyan)
                  Text(
                    "لم يتم اكتشاف أجهزة بعد. شغّل فحص الشبكة لبدء إرسال مسبار ICMP/TCP الفعلي.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                  )
                }
              }
            }
          } else {
            items(hosts, key = { it.ipAddress }) { host ->
              VantaPanelCard {
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  horizontalArrangement = Arrangement.SpaceBetween,
                  verticalAlignment = Alignment.CenterVertically,
                ) {
                  Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                      Text(
                        text = host.ipAddress,
                        style = MaterialTheme.typography.titleMedium,
                        color = CyberCyan,
                        fontWeight = FontWeight.Bold,
                      )
                      if (host.isGateway) StatusPill("GATEWAY", AmberWarn)
                    }
                    Text("Host: ${host.hostname}", style = MaterialTheme.typography.labelSmall)
                    Text(
                      "MAC: ${host.macAddress} | Latency: ${host.latencyMs}ms",
                      style = MaterialTheme.typography.labelSmall,
                      color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (host.openHintPorts.isNotBlank()) {
                      Text(
                        "Probe hits: TCP/${host.openHintPorts}",
                        style = MaterialTheme.typography.labelSmall,
                        color = TerminalGreen,
                      )
                    }
                  }
                  OutlinedButton(
                    onClick = {
                      onQuickPortScanHost(host.ipAddress)
                      subTab = 1
                    },
                    modifier = Modifier.testTag("scan_host_ports_${host.ipAddress}"),
                  ) {
                    Text("المنافذ", style = MaterialTheme.typography.labelSmall)
                  }
                }
              }
            }
          }
          item { Spacer(Modifier.height(16.dp)) }
        }
      }

      1 -> {
        val filteredPorts = remember(ports, portStateFilter) {
          when (portStateFilter) {
            "OPEN" -> ports.filter { it.state == "OPEN" }
            "CLOSED" -> ports.filter { it.state != "OPEN" }
            else -> ports
          }
        }
        LazyColumn(
          modifier = Modifier.fillMaxSize(),
          verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          item {
            VantaPanelCard(accentBorder = BloodRed.copy(alpha = 0.5f)) {
              Text("فاحص المنافذ واكتشاف الخدمات (TCP Connect)", style = MaterialTheme.typography.titleMedium)
              OutlinedTextField(
                value = uiState.portTargetInput,
                onValueChange = onPortTargetChange,
                label = { Text("الهدف (IP أو Domain مصرح به)") },
                singleLine = true,
                textStyle = MaterialTheme.typography.labelMedium,
                modifier = Modifier
                  .fillMaxWidth()
                  .testTag("port_target_input"),
              )
              OutlinedTextField(
                value = uiState.customPortsInput,
                onValueChange = onCustomPortsChange,
                label = { Text("المنافذ (مثال 22,80,443 أو 8000-8090)") },
                singleLine = true,
                textStyle = MaterialTheme.typography.labelMedium,
                modifier = Modifier
                  .fillMaxWidth()
                  .testTag("custom_ports_input"),
              )

              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
              ) {
                listOf("COMMON" to "الشائعة", "WEB" to "الويب", "TOP100" to "1-100").forEach { (key, label) ->
                  FilterChip(
                    selected = false,
                    onClick = { onSelectPortPreset(key) },
                    label = { Text(label, style = MaterialTheme.typography.labelSmall) },
                    colors = FilterChipDefaults.filterChipColors(containerColor = VantaCharcoal900),
                  )
                }
              }

              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                Button(
                  onClick = {
                    if (uiState.portScanProgress.isScanning) onStopPortScan() else onStartPortScan()
                  },
                  colors = ButtonDefaults.buttonColors(
                    containerColor = if (uiState.portScanProgress.isScanning) AmberWarn else BloodRed,
                  ),
                  modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .testTag("start_port_scan_btn"),
                ) {
                  Icon(
                    imageVector = if (uiState.portScanProgress.isScanning) Icons.Filled.Stop else Icons.Filled.PlayArrow,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                  )
                  Spacer(Modifier.width(6.dp))
                  Text(if (uiState.portScanProgress.isScanning) "إيقاف" else "فحص المنافذ")
                }
                IconButton(onClick = onClearPorts, modifier = Modifier.size(48.dp)) {
                  Icon(Icons.Filled.Delete, contentDescription = "مسح نتائج المنافذ")
                }
              }

              if (uiState.portScanProgress.isScanning) {
                val ratio = if (uiState.portScanProgress.total > 0) {
                  uiState.portScanProgress.scanned.toFloat() / uiState.portScanProgress.total.toFloat()
                } else 0f
                LinearProgressIndicator(
                  progress = { ratio },
                  modifier = Modifier.fillMaxWidth(),
                  color = BloodRedBright,
                  trackColor = VantaCharcoal900,
                )
                Text(
                  text = "${uiState.portScanProgress.scanned}/${uiState.portScanProgress.total} — ${uiState.portScanProgress.currentItem}",
                  style = MaterialTheme.typography.labelSmall,
                  color = CyberCyan,
                )
              }
              uiState.portScanProgress.error?.let { err ->
                Text(err, style = MaterialTheme.typography.bodyMedium, color = BloodRedBright)
              }
            }
          }

          item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              listOf("ALL" to "الكل (${ports.size})", "OPEN" to "مفتوحة (${ports.count { it.state == "OPEN" }})", "CLOSED" to "مغلقة").forEach { (k, label) ->
                FilterChip(
                  selected = portStateFilter == k,
                  onClick = { portStateFilter = k },
                  label = { Text(label, style = MaterialTheme.typography.labelSmall) },
                )
              }
            }
          }

          items(filteredPorts, key = { it.id }) { port ->
            val badgeColor = when (port.state) {
              "OPEN" -> TerminalGreen
              "TIMEOUT" -> AmberWarn
              else -> BloodRedBright
            }
            VantaPanelCard {
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                  Text(
                    text = "${port.targetHost}:${port.port} (${port.serviceName})",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                  )
                  Text(
                    text = "Protocol: ${port.protocol} | Latency: ${port.latencyMs}ms",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                  )
                  if (port.banner.isNotBlank()) {
                    Text(
                      text = "Banner: ${port.banner}",
                      style = MaterialTheme.typography.labelSmall,
                      color = CyberCyan,
                    )
                  }
                }
                StatusPill(port.state, badgeColor)
              }
            }
          }
          item { Spacer(Modifier.height(16.dp)) }
        }
      }

      else -> {
        val snap = uiState.networkSnapshot
        LazyColumn(
          modifier = Modifier.fillMaxSize(),
          verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          item {
            VantaPanelCard(accentBorder = CyberCyan.copy(alpha = 0.4f)) {
              Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Filled.Router, contentDescription = null, tint = CyberCyan)
                Text("واجهات النظام الفعلية وجدول ARP", style = MaterialTheme.typography.titleMedium)
              }
              if (snap != null) {
                Text("Transport: ${snap.transportLabel} | Gateway: ${snap.gatewayIp}", style = MaterialTheme.typography.labelMedium)
                Text("DNS: ${snap.dnsServers.joinToString(", ").ifBlank { "None" }}", style = MaterialTheme.typography.labelSmall)
                Text(snap.osLimitationsNote, style = MaterialTheme.typography.bodyMedium, color = AmberWarn)
              }
            }
          }
          items(snap?.interfaces.orEmpty()) { iface ->
            VantaPanelCard {
              Text("${iface.name} — ${iface.cidr}", style = MaterialTheme.typography.labelMedium, color = CyberCyan)
              Text("IP: ${iface.ipAddress} | MAC: ${iface.macAddress} | Loopback=${iface.isLoopback}", style = MaterialTheme.typography.labelSmall)
            }
          }
          if (snap != null && snap.arpEntries.isNotEmpty()) {
            item {
              VantaPanelCard {
                Text("ARP Neighbor Cache", style = MaterialTheme.typography.titleMedium)
                snap.arpEntries.forEach { (ip, mac) ->
                  Text("$ip -> $mac", style = MaterialTheme.typography.labelSmall, color = TerminalGreen)
                }
              }
            }
          }
          item { Spacer(Modifier.height(16.dp)) }
        }
      }
    }
  }
}
