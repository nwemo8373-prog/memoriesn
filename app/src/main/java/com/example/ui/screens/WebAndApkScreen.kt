package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.db.ApkReportEntity
import com.example.data.db.WebAuditEntity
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

@Composable
fun WebAndApkScreen(
  uiState: VantaWorkbenchUiState,
  webAudits: List<WebAuditEntity>,
  apkReports: List<ApkReportEntity>,
  onWebUrlChange: (String) -> Unit,
  onRunWebAudit: () -> Unit,
  onClearWebAudits: () -> Unit,
  onPickApkFile: () -> Unit,
  onAnalyzeSelfApk: () -> Unit,
  onClearApkReports: () -> Unit,
) {
  var subTab by remember { mutableIntStateOf(0) }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .padding(horizontal = 16.dp),
  ) {
    Spacer(Modifier.height(8.dp))
    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
      val tabs = listOf("Web Security Audit", "Static APK Analyzer")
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
          modifier = Modifier.testTag("auditor_subtab_$index"),
        ) {
          Text(title, style = MaterialTheme.typography.labelSmall, maxLines = 1)
        }
      }
    }
    Spacer(Modifier.height(10.dp))

    if (subTab == 0) {
      LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        item {
          VantaPanelCard(accentBorder = BloodRed.copy(alpha = 0.5f)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              Icon(Icons.Filled.Language, contentDescription = null, tint = BloodRedBright)
              Text("تدقيق المواقع وشهادات TLS وترويسات OWASP", style = MaterialTheme.typography.titleMedium)
            }
            OutlinedTextField(
              value = uiState.webUrlInput,
              onValueChange = onWebUrlChange,
              label = { Text("رابط الموقع المصرح بفحصه (مثال https://example.com)") },
              singleLine = true,
              textStyle = MaterialTheme.typography.labelMedium,
              modifier = Modifier
                .fillMaxWidth()
                .testTag("web_url_input"),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              Button(
                onClick = onRunWebAudit,
                enabled = !uiState.isWebAuditing,
                colors = ButtonDefaults.buttonColors(containerColor = BloodRed),
                modifier = Modifier
                  .weight(1f)
                  .height(48.dp)
                  .testTag("run_web_audit_btn"),
              ) {
                Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(if (uiState.isWebAuditing) "جاري الفحص..." else "بدء التدقيق الفعلي")
              }
              IconButton(onClick = onClearWebAudits, modifier = Modifier.size(48.dp)) {
                Icon(Icons.Filled.Delete, contentDescription = "مسح نتائج المواقع")
              }
            }
            if (uiState.isWebAuditing) {
              LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = BloodRedBright)
            }
            uiState.webAuditError?.let { err ->
              Text(err, style = MaterialTheme.typography.bodyMedium, color = BloodRedBright)
            }
          }
        }

        items(webAudits, key = { it.id }) { audit ->
          val riskColor = when {
            audit.riskScore >= 60 -> BloodRedBright
            audit.riskScore >= 30 -> AmberWarn
            else -> TerminalGreen
          }
          VantaPanelCard(accentBorder = riskColor.copy(alpha = 0.45f)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Text(audit.targetUrl, style = MaterialTheme.typography.labelMedium, color = CyberCyan, modifier = Modifier.weight(1f))
              StatusPill("RISK ${audit.riskScore}/100", riskColor)
            }
            Text("DNS: ${audit.resolvedIps} | HTTP ${audit.httpStatus} | TLS ${audit.tlsVersion}", style = MaterialTheme.typography.labelSmall)
            Text("Cert Subject: ${audit.certSubject}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("Missing Security Headers: ${audit.missingHeaders}", style = MaterialTheme.typography.labelSmall, color = AmberWarn)
            Text(
              text = audit.findingsSummary,
              style = MaterialTheme.typography.labelSmall,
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
    } else {
      LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        item {
          VantaPanelCard(accentBorder = CyberCyan.copy(alpha = 0.5f)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              Icon(Icons.Filled.Android, contentDescription = null, tint = TerminalGreen)
              Text("محلل ملفات APK الثابت (بدون تنفيذ)", style = MaterialTheme.typography.titleMedium)
            }
            Text(
              "يفحص الحزمة والشهادات والأذونات وبصمة SHA-256 ومؤشرات الخطورة بشكل ثابت دون تشغيل أي ملف APK.",
              style = MaterialTheme.typography.bodyMedium,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              Button(
                onClick = onPickApkFile,
                enabled = !uiState.isApkAnalyzing,
                colors = ButtonDefaults.buttonColors(containerColor = BloodRed),
                modifier = Modifier
                  .weight(1f)
                  .height(48.dp)
                  .testTag("pick_apk_btn"),
              ) {
                Icon(Icons.Filled.FileOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("اختيار ملف APK")
              }
              OutlinedButton(
                onClick = onAnalyzeSelfApk,
                enabled = !uiState.isApkAnalyzing,
                modifier = Modifier
                  .height(48.dp)
                  .testTag("analyze_self_apk_btn"),
              ) {
                Text("فحص التطبيق")
              }
              IconButton(onClick = onClearApkReports, modifier = Modifier.size(48.dp)) {
                Icon(Icons.Filled.Delete, contentDescription = "مسح تقارير APK")
              }
            }
            if (uiState.isApkAnalyzing) {
              LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = TerminalGreen)
            }
            uiState.apkError?.let { err ->
              Text(err, style = MaterialTheme.typography.bodyMedium, color = BloodRedBright)
            }
          }
        }

        items(apkReports, key = { it.id }) { report ->
          val riskColor = when {
            report.riskScore >= 50 -> BloodRedBright
            report.riskScore >= 25 -> AmberWarn
            else -> TerminalGreen
          }
          VantaPanelCard(accentBorder = riskColor.copy(alpha = 0.45f)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Column(modifier = Modifier.weight(1f)) {
                Text(report.packageName, style = MaterialTheme.typography.labelMedium, color = CyberCyan)
                Text("${report.displayName} | v${report.versionName} (SDK ${report.minSdk}..${report.targetSdk})", style = MaterialTheme.typography.labelSmall)
              }
              StatusPill("RISK ${report.riskScore}/100", riskColor)
            }
            Text("APK SHA-256: ${report.sha256Hash}", style = MaterialTheme.typography.labelSmall)
            Text("Cert SHA-256: ${report.certSha256}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("Permissions (${report.permissionsCount}) High-Risk:\n${report.highRiskPermissions}", style = MaterialTheme.typography.labelSmall, color = AmberWarn)
            Text(
              text = report.flagsSummary,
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
