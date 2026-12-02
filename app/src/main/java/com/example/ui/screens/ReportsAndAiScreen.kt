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
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.CloudDone
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Save
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.firebase.OperationLog
import com.example.firebase.SecurityReport
import com.example.ui.components.StatusPill
import com.example.ui.components.VantaPanelCard
import com.example.ui.theme.AmberWarn
import com.example.ui.theme.BloodRed
import com.example.ui.theme.BloodRedBright
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.TerminalGreen
import com.example.ui.theme.VantaBlack
import com.example.ui.theme.VantaCharcoal600
import com.example.ui.viewmodel.CloudUiState
import com.example.ui.viewmodel.VantaWorkbenchUiState

@Composable
fun ReportsAndAiScreen(
  uiState: VantaWorkbenchUiState,
  cloudOperations: CloudUiState<List<OperationLog>>,
  cloudReports: CloudUiState<List<SecurityReport>>,
  summaryPreview: String,
  onAnalyzeWithAi: () -> Unit,
  onSaveReportToCloud: () -> Unit,
  onExportJson: () -> Unit,
  onDeleteOperation: (String) -> Unit,
  onDeleteReport: (String) -> Unit,
  onSignOut: () -> Unit,
) {
  LazyColumn(
    modifier = Modifier
      .fillMaxSize()
      .padding(horizontal = 16.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    item { Spacer(Modifier.height(4.dp)) }

    // AI Analyst + Export Panel
    item {
      VantaPanelCard(accentBorder = BloodRed.copy(alpha = 0.6f)) {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(Icons.Filled.AutoAwesome, contentDescription = null, tint = BloodRedBright)
            Text("مساعد Gemini الأمني والتقارير", style = MaterialTheme.typography.titleMedium)
          }
          IconButton(
            onClick = onSignOut,
            modifier = Modifier.testTag("sign_out_btn"),
          ) {
            Icon(Icons.AutoMirrored.Filled.Logout, contentDescription = "تسجيل الخروج", tint = AmberWarn)
          }
        }

        Text(
          text = summaryPreview,
          style = MaterialTheme.typography.labelSmall,
          color = CyberCyan,
          modifier = Modifier
            .fillMaxWidth()
            .background(VantaBlack, RoundedCornerShape(8.dp))
            .border(1.dp, VantaCharcoal600, RoundedCornerShape(8.dp))
            .padding(10.dp),
        )

        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          Button(
            onClick = onAnalyzeWithAi,
            enabled = !uiState.isAiAnalyzing,
            colors = ButtonDefaults.buttonColors(containerColor = BloodRed),
            modifier = Modifier
              .weight(1f)
              .height(48.dp)
              .testTag("ai_analyze_btn"),
          ) {
            Text(if (uiState.isAiAnalyzing) "جاري التحليل..." else "تحليل النتائج بـ Gemini")
          }
          OutlinedButton(
            onClick = onSaveReportToCloud,
            modifier = Modifier
              .height(48.dp)
              .testTag("save_cloud_report_btn"),
          ) {
            Icon(Icons.Filled.Save, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(4.dp))
            Text("حفظ")
          }
          OutlinedButton(
            onClick = onExportJson,
            modifier = Modifier
              .height(48.dp)
              .testTag("export_json_btn"),
          ) {
            Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(4.dp))
            Text("JSON")
          }
        }

        if (uiState.isAiAnalyzing) {
          LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = BloodRedBright)
        }
        uiState.aiAnalysisError?.let { err ->
          Text(err, style = MaterialTheme.typography.bodyMedium, color = BloodRedBright)
        }
        uiState.aiAnalysisResult?.let { analysis ->
          Text(
            text = analysis,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier
              .fillMaxWidth()
              .background(VantaBlack, RoundedCornerShape(8.dp))
              .border(1.dp, TerminalGreen.copy(alpha = 0.4f), RoundedCornerShape(8.dp))
              .padding(10.dp),
          )
        }
      }
    }

    // Cloud Operations History
    item {
      Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Icon(Icons.Filled.CloudDone, contentDescription = null, tint = TerminalGreen, modifier = Modifier.size(18.dp))
        Text("سجل العمليات المتزامن عبر Firestore", style = MaterialTheme.typography.titleMedium)
      }
    }

    when (cloudOperations) {
      is CloudUiState.Loading -> {
        item { CircularProgressIndicator(color = BloodRedBright) }
      }
      is CloudUiState.Error -> {
        item {
          VantaPanelCard(accentBorder = BloodRedBright) {
            Text("Cloud Operations Error: ${cloudOperations.message}", color = BloodRedBright)
          }
        }
      }
      is CloudUiState.Success -> {
        if (cloudOperations.data.isEmpty()) {
          item {
            VantaPanelCard {
              Text("لا توجد عمليات سحابية بعد.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
          }
        } else {
          items(cloudOperations.data, key = { it.id }) { op ->
            val stColor = when (op.status) {
              "COMPLETED" -> TerminalGreen
              "FAILED" -> BloodRedBright
              else -> AmberWarn
            }
            VantaPanelCard {
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Column(modifier = Modifier.weight(1f)) {
                  Text("${op.toolType} -> ${op.target}", style = MaterialTheme.typography.labelMedium, color = CyberCyan)
                  Text(op.summary, style = MaterialTheme.typography.bodyMedium)
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                  StatusPill("${op.status} (${op.findingsCount})", stColor)
                  IconButton(onClick = { onDeleteOperation(op.id) }) {
                    Icon(Icons.Filled.Delete, contentDescription = "حذف العملية")
                  }
                }
              }
            }
          }
        }
      }
    }

    // Cloud Reports
    item {
      Text("التقارير الأمنية المحفوظة", style = MaterialTheme.typography.titleMedium)
    }

    when (cloudReports) {
      is CloudUiState.Loading -> {
        item { CircularProgressIndicator(color = CyberCyan) }
      }
      is CloudUiState.Error -> {
        item {
          VantaPanelCard(accentBorder = BloodRedBright) {
            Text("Cloud Reports Error: ${cloudReports.message}", color = BloodRedBright)
          }
        }
      }
      is CloudUiState.Success -> {
        items(cloudReports.data, key = { it.id }) { rep ->
          VantaPanelCard {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Column(modifier = Modifier.weight(1f)) {
                Text(rep.title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                Text("${rep.target} | Risk ${rep.riskScore}/100", style = MaterialTheme.typography.labelSmall, color = AmberWarn)
              }
              IconButton(onClick = { onDeleteReport(rep.id) }) {
                Icon(Icons.Filled.Delete, contentDescription = "حذف التقرير")
              }
            }
            Text(rep.content, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
          }
        }
      }
    }

    item { Spacer(Modifier.height(16.dp)) }
  }
}
