package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.db.CapturedPacketEntity
import com.example.data.db.MitmExchangeEntity
import com.example.engine.MitmLabStatus
import com.example.ui.components.StatusPill
import com.example.ui.components.VantaPanelCard
import com.example.ui.theme.AmberWarn
import com.example.ui.theme.BloodRed
import com.example.ui.theme.BloodRedBright
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.TerminalGreen
import com.example.ui.theme.VantaBlack
import com.example.ui.theme.VantaCharcoal600
import com.example.ui.theme.VantaCharcoal800
import com.example.ui.viewmodel.VantaWorkbenchUiState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TrafficAndMitmScreen(
  uiState: VantaWorkbenchUiState,
  packets: List<CapturedPacketEntity>,
  mitmExchanges: List<MitmExchangeEntity>,
  mitmStatus: MitmLabStatus,
  isVpnCapturing: Boolean,
  onToggleVpnCapture: () -> Unit,
  onImportPcap: () -> Unit,
  onClearPackets: () -> Unit,
  onPacketFilterChange: (String) -> Unit,
  onPacketSearchChange: (String) -> Unit,
  onSelectPacket: (CapturedPacketEntity?) -> Unit,
  onToggleMitmLab: () -> Unit,
  onMitmModeChange: (String) -> Unit,
  onMitmRuleChange: (String) -> Unit,
  onMitmMethodChange: (String) -> Unit,
  onMitmPathChange: (String) -> Unit,
  onMitmBodyChange: (String) -> Unit,
  onExecuteMitmExchange: () -> Unit,
  onClearMitmExchanges: () -> Unit,
) {
  var subTab by remember { mutableIntStateOf(0) }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .padding(horizontal = 16.dp),
  ) {
    Spacer(Modifier.height(8.dp))
    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
      val tabs = listOf("Packet Analyzer", "MITM Lab (127.0.0.1)")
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
          modifier = Modifier.testTag("traffic_subtab_$index"),
        ) {
          Text(title, style = MaterialTheme.typography.labelSmall, maxLines = 1)
        }
      }
    }
    Spacer(Modifier.height(10.dp))

    if (subTab == 0) {
      val filteredPackets = remember(packets, uiState.selectedPacketFilter, uiState.packetSearchQuery) {
        packets.filter { p ->
          val protoMatch = uiState.selectedPacketFilter == "ALL" || p.protocol == uiState.selectedPacketFilter
          val q = uiState.packetSearchQuery.trim()
          val queryMatch = q.isEmpty() ||
            p.sourceIp.contains(q, true) ||
            p.destIp.contains(q, true) ||
            p.infoSummary.contains(q, true) ||
            p.protocol.contains(q, true)
          protoMatch && queryMatch
        }
      }

      LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        item {
          VantaPanelCard(accentBorder = CyberCyan.copy(alpha = 0.5f)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Text("محلل الحزم (VPN TUN + PCAP + Lab Tap)", style = MaterialTheme.typography.titleMedium)
              StatusPill(
                text = if (isVpnCapturing) "VPN LIVE" else "IDLE",
                color = if (isVpnCapturing) TerminalGreen else AmberWarn,
              )
            }
            Text(
              "يستخدم نظام Android واجهة VpnService TUN لالتقاط حزم IPv4 الفعلية بدون Root، أو يمكنك استيراد ملف .pcap ثنائي أو التقاط حركة المختبر المعزول.",
              style = MaterialTheme.typography.bodyMedium,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Button(
                onClick = onToggleVpnCapture,
                colors = ButtonDefaults.buttonColors(
                  containerColor = if (isVpnCapturing) AmberWarn else BloodRed,
                ),
                modifier = Modifier
                  .weight(1f)
                  .height(48.dp)
                  .testTag("toggle_vpn_capture_btn"),
              ) {
                Icon(
                  imageVector = if (isVpnCapturing) Icons.Filled.Stop else Icons.Filled.VpnKey,
                  contentDescription = null,
                  modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(6.dp))
                Text(if (isVpnCapturing) "إيقاف VPN" else "التقاط VPN")
              }
              OutlinedButton(
                onClick = onImportPcap,
                modifier = Modifier
                  .height(48.dp)
                  .testTag("import_pcap_btn"),
              ) {
                Icon(Icons.Filled.FileOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text("PCAP")
              }
              IconButton(onClick = onClearPackets, modifier = Modifier.size(48.dp)) {
                Icon(Icons.Filled.Delete, contentDescription = "مسح الحزم")
              }
            }
            OutlinedTextField(
              value = uiState.packetSearchQuery,
              onValueChange = onPacketSearchChange,
              label = { Text("بحث في IP أو البروتوكول أو المحتوى") },
              singleLine = true,
              textStyle = MaterialTheme.typography.labelMedium,
              modifier = Modifier.fillMaxWidth(),
            )
            Row(
              modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
              horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
              listOf("ALL", "TCP", "UDP", "DNS", "HTTP", "TLS", "ICMP").forEach { proto ->
                FilterChip(
                  selected = uiState.selectedPacketFilter == proto,
                  onClick = { onPacketFilterChange(proto) },
                  label = { Text(proto, style = MaterialTheme.typography.labelSmall) },
                )
              }
            }
          }
        }

        if (filteredPackets.isEmpty()) {
          item {
            VantaPanelCard {
              Text(
                "لا توجد حزم مسجلة بعد. شغّل التقاط VPN أو استورد ملف .pcap أو نفّذ تبادل في مختبر MITM لعرض الحزم الفعلية.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
          }
        } else {
          items(filteredPackets, key = { it.id }) { pkt ->
            val protoColor = when (pkt.protocol) {
              "HTTP" -> BloodRedBright
              "TLS" -> TerminalGreen
              "DNS" -> AmberWarn
              else -> CyberCyan
            }
            VantaPanelCard(
              modifier = Modifier
                .clickable { onSelectPacket(pkt) }
                .testTag("packet_card_${pkt.id}"),
            ) {
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = "${pkt.sourceIp}:${pkt.sourcePort} -> ${pkt.destIp}:${pkt.destPort}",
                  style = MaterialTheme.typography.labelMedium,
                  color = MaterialTheme.colorScheme.onSurface,
                  modifier = Modifier.weight(1f),
                )
                StatusPill("${pkt.protocol} ${pkt.lengthBytes}B", protoColor)
              }
              Text(
                text = pkt.infoSummary,
                style = MaterialTheme.typography.labelSmall,
                color = protoColor,
              )
            }
          }
        }
        item { Spacer(Modifier.height(16.dp)) }
      }

      uiState.selectedPacket?.let { pkt ->
        ModalBottomSheet(
          onDismissRequest = { onSelectPacket(null) },
          containerColor = VantaCharcoal800,
        ) {
          Column(
            modifier = Modifier
              .fillMaxWidth()
              .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Text("تفاصيل الحزمة (${pkt.protocol})", style = MaterialTheme.typography.titleLarge)
              IconButton(onClick = { onSelectPacket(null) }) {
                Icon(Icons.Filled.Close, contentDescription = "إغلاق")
              }
            }
            Text("Source: ${pkt.sourceIp}:${pkt.sourcePort}", style = MaterialTheme.typography.labelMedium, color = CyberCyan)
            Text("Dest: ${pkt.destIp}:${pkt.destPort} | Mode: ${pkt.sourceMode}", style = MaterialTheme.typography.labelMedium)
            Text("Info: ${pkt.infoSummary}", style = MaterialTheme.typography.labelSmall, color = AmberWarn)
            if (pkt.payloadPreview.isNotBlank()) {
              Text("ASCII Payload:", style = MaterialTheme.typography.titleMedium)
              Text(
                text = pkt.payloadPreview,
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier
                  .fillMaxWidth()
                  .background(VantaBlack, RoundedCornerShape(8.dp))
                  .border(1.dp, VantaCharcoal600, RoundedCornerShape(8.dp))
                  .padding(10.dp),
              )
            }
            Text("Hex Dump:", style = MaterialTheme.typography.titleMedium)
            Text(
              text = pkt.hexDump,
              style = MaterialTheme.typography.labelSmall,
              color = TerminalGreen,
              modifier = Modifier
                .fillMaxWidth()
                .background(VantaBlack, RoundedCornerShape(8.dp))
                .border(1.dp, VantaCharcoal600, RoundedCornerShape(8.dp))
                .padding(10.dp),
            )
            Spacer(Modifier.height(16.dp))
          }
        }
      }
    } else {
      // Isolated MITM Laboratory
      LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        item {
          VantaPanelCard(accentBorder = BloodRed.copy(alpha = 0.65f)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Filled.Shield, contentDescription = null, tint = BloodRedBright)
                Text("ISOLATED MITM LAB (127.0.0.1)", style = MaterialTheme.typography.titleMedium)
              }
              StatusPill(
                text = if (mitmStatus.isRunning) "PROXY:${mitmStatus.proxyPort}" else "STOPPED",
                color = if (mitmStatus.isRunning) TerminalGreen else AmberWarn,
              )
            }
            Text(
              "بيئة اختبار معزولة تماماً على عنوان Loopback 127.0.0.1 فقط — خادم هدف حقيقي ووسيط TCP Proxy فعلي بدون المساس بأي أجهزة خارجية أو جمع بيانات خاصة.",
              style = MaterialTheme.typography.bodyMedium,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Button(
              onClick = onToggleMitmLab,
              colors = ButtonDefaults.buttonColors(
                containerColor = if (mitmStatus.isRunning) AmberWarn else BloodRed,
              ),
              modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
                .testTag("toggle_mitm_lab_btn"),
            ) {
              Icon(
                imageVector = if (mitmStatus.isRunning) Icons.Filled.Stop else Icons.Filled.PlayArrow,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
              )
              Spacer(Modifier.width(6.dp))
              Text(
                if (mitmStatus.isRunning) {
                  "إيقاف المختبر (Proxy:${mitmStatus.proxyPort} -> Target:${mitmStatus.targetPort})"
                } else {
                  "تشغيل خادم الهدف والوسيط المعزول"
                }
              )
            }

            Text("وضع الاتصال:", style = MaterialTheme.typography.labelMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              listOf("PLAINTEXT_HTTP" to "HTTP (قابل للاعتراض)", "STRICT_TLS" to "Strict TLS (حماية)").forEach { (m, label) ->
                FilterChip(
                  selected = uiState.mitmMode == m,
                  onClick = { onMitmModeChange(m) },
                  label = { Text(label, style = MaterialTheme.typography.labelSmall) },
                )
              }
            }

            Text("قاعدة الوسيط:", style = MaterialTheme.typography.labelMedium)
            Row(
              modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
              horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
              listOf(
                "OBSERVE" to "مراقبة فقط",
                "INJECT_HEADER" to "حقن ترويسة",
                "TAMPER_BODY" to "تعديل الاستجابة",
              ).forEach { (r, label) ->
                FilterChip(
                  selected = uiState.mitmRule == r,
                  onClick = { onMitmRuleChange(r) },
                  label = { Text(label, style = MaterialTheme.typography.labelSmall) },
                )
              }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              listOf("GET", "POST").forEach { m ->
                FilterChip(
                  selected = uiState.mitmMethod == m,
                  onClick = { onMitmMethodChange(m) },
                  label = { Text(m, style = MaterialTheme.typography.labelSmall) },
                )
              }
              OutlinedTextField(
                value = uiState.mitmPath,
                onValueChange = onMitmPathChange,
                label = { Text("المسار") },
                singleLine = true,
                textStyle = MaterialTheme.typography.labelSmall,
                modifier = Modifier.weight(1f),
              )
            }

            if (uiState.mitmMethod == "POST") {
              OutlinedTextField(
                value = uiState.mitmRequestBody,
                onValueChange = onMitmBodyChange,
                label = { Text("جسم الطلب JSON") },
                textStyle = MaterialTheme.typography.labelSmall,
                modifier = Modifier.fillMaxWidth(),
              )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              Button(
                onClick = onExecuteMitmExchange,
                enabled = !uiState.isMitmExecuting,
                colors = ButtonDefaults.buttonColors(containerColor = BloodRed),
                modifier = Modifier
                  .weight(1f)
                  .height(48.dp)
                  .testTag("execute_mitm_exchange_btn"),
              ) {
                Text(if (uiState.isMitmExecuting) "جاري التنفيذ..." else "تنفيذ اتصال فعلي عبر الوسيط")
              }
              IconButton(onClick = onClearMitmExchanges, modifier = Modifier.size(48.dp)) {
                Icon(Icons.Filled.Delete, contentDescription = "مسح سجل المختبر")
              }
            }
          }
        }

        items(mitmExchanges, key = { it.id }) { ex ->
          val badgeColor = when {
            ex.tlsBlocked -> CyberCyan
            ex.modified -> BloodRedBright
            else -> TerminalGreen
          }
          val badgeLabel = when {
            ex.tlsBlocked -> "TLS BLOCKED"
            ex.modified -> "MODIFIED"
            else -> "INTERCEPTED"
          }
          VantaPanelCard(accentBorder = badgeColor.copy(alpha = 0.45f)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Text("${ex.method} ${ex.url}", style = MaterialTheme.typography.labelMedium, modifier = Modifier.weight(1f))
              StatusPill(badgeLabel, badgeColor)
            }
            Text("HTTP ${ex.responseCode} | Rule: ${ex.ruleApplied} | ${ex.latencyMs}ms", style = MaterialTheme.typography.labelSmall, color = AmberWarn)
            Text(ex.notes, style = MaterialTheme.typography.bodyMedium)
            Text(
              text = "Req Headers:\n${ex.requestHeaders}\n\nResp Body:\n${ex.responseBody}",
              style = MaterialTheme.typography.labelSmall,
              color = TerminalGreen,
              modifier = Modifier
                .fillMaxWidth()
                .background(VantaBlack, RoundedCornerShape(8.dp))
                .border(1.dp, VantaCharcoal600, RoundedCornerShape(8.dp))
                .padding(8.dp),
            )
          }
        }
        item { Spacer(Modifier.height(16.dp)) }
      }
    }
  }
}
