package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.db.DiscoveredHostEntity
import com.example.data.db.PortResultEntity
import com.example.data.db.TerminalLogEntity
import com.example.ui.components.AnimatedTopologyCanvas
import com.example.ui.components.MetricBox
import com.example.ui.components.StatusPill
import com.example.ui.components.VantaPanelCard
import com.example.ui.theme.AmberWarn
import com.example.ui.theme.BloodRed
import com.example.ui.theme.BloodRedBright
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.TerminalGreen
import com.example.ui.theme.VantaBlack
import com.example.ui.theme.VantaCharcoal600
import com.example.ui.theme.VantaCharcoal900
import com.example.ui.viewmodel.VantaWorkbenchUiState

@Composable
fun DashboardScreen(
  uiState: VantaWorkbenchUiState,
  hosts: List<DiscoveredHostEntity>,
  ports: List<PortResultEntity>,
  packetsCount: Int,
  mitmCount: Int,
  terminalLogs: List<TerminalLogEntity>,
  onRefreshNetwork: () -> Unit,
  onTerminalInputChange: (String) -> Unit,
  onSubmitTerminal: (String?) -> Unit,
  onClearTerminal: () -> Unit,
  onNavigateTab: (String) -> Unit,
) {
  val snap = uiState.networkSnapshot
  val openPortsCount = ports.count { it.state == "OPEN" }

  LazyColumn(
    modifier = Modifier
      .fillMaxSize()
      .padding(horizontal = 16.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    item { Spacer(Modifier.height(4.dp)) }

    // Command Center Header
    item {
      VantaPanelCard(accentBorder = BloodRed.copy(alpha = 0.55f)) {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Column(modifier = Modifier.weight(1f)) {
            Text(
              text = "VANTA HACKER X // COMMAND CENTER",
              style = MaterialTheme.typography.titleLarge,
              color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
              text = "المراقبة الفورية وتشغيل الوحدات عبر الطرفية والذكاء الاصطناعي",
              style = MaterialTheme.typography.bodyMedium,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
          IconButton(
            onClick = onRefreshNetwork,
            modifier = Modifier.testTag("refresh_network_btn"),
          ) {
            Icon(
              imageVector = Icons.Filled.Refresh,
              contentDescription = "تحديث الشبكة",
              tint = CyberCyan,
            )
          }
        }

        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          StatusPill(
            text = if (snap?.isConnected == true) "NET: ${snap.transportLabel}" else "OFFLINE",
            color = if (snap?.isConnected == true) TerminalGreen else AmberWarn,
          )
          StatusPill(
            text = "IP: ${snap?.activeIp ?: "..."}",
            color = CyberCyan,
          )
          StatusPill(
            text = "CIDR: ${snap?.defaultCidr ?: "..."}",
            color = BloodRedBright,
          )
        }

        if (snap != null) {
          Text(
            text = "DNS: ${snap.dnsServers.joinToString(", ").ifBlank { "N/A" }} | ${snap.osLimitationsNote}",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }
      }
    }

    // Telemetry Metrics Grid
    item {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        MetricBox(
          label = "أجهزة مكتشفة",
          value = hosts.size.toString(),
          accent = TerminalGreen,
          modifier = Modifier.weight(1f),
        )
        MetricBox(
          label = "منافذ مفتوحة",
          value = openPortsCount.toString(),
          accent = BloodRedBright,
          modifier = Modifier.weight(1f),
        )
        MetricBox(
          label = "الحزم / MITM",
          value = "$packetsCount / $mitmCount",
          accent = CyberCyan,
          modifier = Modifier.weight(1f),
        )
      }
    }

    // Animated Topology Visualization
    item {
      AnimatedTopologyCanvas(
        localIp = snap?.activeIp ?: "127.0.0.1",
        gatewayIp = snap?.gatewayIp ?: "N/A",
        hosts = hosts,
        isScanning = uiState.netScanProgress.isScanning || uiState.portScanProgress.isScanning,
      )
    }

    // Quick Tool Launcher
    item {
      Row(
        modifier = Modifier
          .fillMaxWidth()
          .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        val launchers = listOf(
          Triple("network", "فحص الشبكة والمنافذ", Icons.Filled.Lan),
          Triple("traffic", "الحزم و MITM Lab", Icons.Filled.Hub),
          Triple("auditor", "فحص الويب و APK", Icons.Filled.Security),
          Triple("reports", "محلل Gemini والتقارير", Icons.Filled.Warning),
        )
        launchers.forEach { (route, label, icon) ->
          AssistChip(
            onClick = { onNavigateTab(route) },
            label = { Text(label, style = MaterialTheme.typography.bodyMedium) },
            leadingIcon = {
              Icon(icon, contentDescription = null, tint = BloodRedBright, modifier = Modifier.size(16.dp))
            },
            colors = AssistChipDefaults.assistChipColors(
              containerColor = VantaCharcoal900,
              labelColor = MaterialTheme.colorScheme.onSurface,
            ),
            modifier = Modifier.testTag("launcher_$route"),
          )
        }
      }
    }

    // AI Command Terminal
    item {
      VantaPanelCard(accentBorder = BloodRed.copy(alpha = 0.6f)) {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
              imageVector = Icons.Filled.Terminal,
              contentDescription = null,
              tint = BloodRedBright,
              modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(8.dp))
            Text(
              text = "AI COMMAND TERMINAL",
              style = MaterialTheme.typography.titleMedium,
              color = MaterialTheme.colorScheme.onSurface,
            )
          }
          IconButton(
            onClick = onClearTerminal,
            modifier = Modifier.testTag("clear_terminal_btn"),
          ) {
            Icon(
              imageVector = Icons.Filled.DeleteSweep,
              contentDescription = "مسح الطرفية",
              tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        }

        // Quick command presets
        Row(
          modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          val quickCmds = listOf(
            "scan network",
            "scan ports 127.0.0.1",
            "capture test traffic",
            "analyze packets",
            "inspect dns example.com",
            "check website security https://example.com",
            "analyze apk",
            "generate report",
          )
          quickCmds.forEach { cmd ->
            AssistChip(
              onClick = { onSubmitTerminal(cmd) },
              label = { Text(cmd, style = MaterialTheme.typography.labelSmall) },
              colors = AssistChipDefaults.assistChipColors(
                containerColor = VantaBlack,
                labelColor = CyberCyan,
              ),
            )
          }
        }

        if (uiState.isTerminalBusy) {
          LinearProgressIndicator(
            modifier = Modifier.fillMaxWidth(),
            color = BloodRedBright,
            trackColor = VantaCharcoal900,
          )
        }

        // Terminal output console
        Column(
          modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 160.dp, max = 300.dp)
            .background(VantaBlack, RoundedCornerShape(10.dp))
            .border(1.dp, VantaCharcoal600, RoundedCornerShape(10.dp))
            .padding(10.dp),
          verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          if (terminalLogs.isEmpty()) {
            Text(
              text = "vanta@local:~# اكتب أمراً بالعربية أو الإنجليزية (مثال: scan ports 127.0.0.1 أو افحص الشبكة)",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          } else {
            terminalLogs.takeLast(14).forEach { entry ->
              val color = when {
                entry.isError -> BloodRedBright
                entry.source == "USER" -> CyberCyan
                entry.source == "AI" -> AmberWarn
                entry.source == "TOOL" -> TerminalGreen
                else -> MaterialTheme.colorScheme.onSurface
              }
              Text(
                text = "[${entry.source}] ${entry.output}",
                style = MaterialTheme.typography.labelSmall,
                color = color,
              )
            }
          }
        }

        Row(
          modifier = Modifier.fillMaxWidth(),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          OutlinedTextField(
            value = uiState.terminalInput,
            onValueChange = onTerminalInputChange,
            placeholder = {
              Text(
                "أمر تقني أو طلب بالعربية / English...",
                style = MaterialTheme.typography.bodyMedium,
              )
            },
            singleLine = true,
            textStyle = MaterialTheme.typography.labelMedium,
            modifier = Modifier
              .weight(1f)
              .testTag("terminal_input"),
          )
          FilledTonalIconButton(
            onClick = { onSubmitTerminal(null) },
            enabled = !uiState.isTerminalBusy && uiState.terminalInput.isNotBlank(),
            colors = IconButtonDefaults.filledTonalIconButtonColors(
              containerColor = BloodRed,
              contentColor = MaterialTheme.colorScheme.onPrimary,
            ),
            modifier = Modifier
              .size(52.dp)
              .testTag("terminal_send_btn"),
          ) {
            Icon(
              imageVector = Icons.AutoMirrored.Filled.Send,
              contentDescription = "تنفيذ الأمر",
            )
          }
        }
      }
    }

    // Recent Discovered Hosts Preview
    if (hosts.isNotEmpty()) {
      item {
        Text(
          text = "الأجهزة المكتشفة حديثاً (${hosts.size})",
          style = MaterialTheme.typography.titleMedium,
          color = MaterialTheme.colorScheme.onSurface,
        )
      }
      items(hosts.take(4), key = { it.ipAddress }) { host ->
        VantaPanelCard {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Column(modifier = Modifier.weight(1f)) {
              Text(
                text = host.ipAddress,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = CyberCyan,
              )
              Text(
                text = "${host.hostname} | MAC: ${host.macAddress}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
            StatusPill(
              text = "${host.latencyMs}ms",
              color = if (host.isGateway) AmberWarn else TerminalGreen,
            )
          }
        }
      }
    }

    item { Spacer(Modifier.height(16.dp)) }
  }
}
