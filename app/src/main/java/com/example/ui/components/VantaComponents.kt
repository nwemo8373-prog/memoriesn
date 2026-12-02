package com.example.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.db.DiscoveredHostEntity
import com.example.ui.theme.AmberWarn
import com.example.ui.theme.BloodRed
import com.example.ui.theme.BloodRedBright
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.TerminalGreen
import com.example.ui.theme.VantaBlack
import com.example.ui.theme.VantaCharcoal600
import com.example.ui.theme.VantaCharcoal800
import com.example.ui.theme.VantaCharcoal900
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

@Composable
fun VantaPanelCard(
  modifier: Modifier = Modifier,
  accentBorder: Color = VantaCharcoal600,
  content: @Composable ColumnScope.() -> Unit,
) {
  Card(
    modifier = modifier.fillMaxWidth(),
    colors = CardDefaults.cardColors(containerColor = VantaCharcoal800),
    border = BorderStroke(1.dp, accentBorder),
    shape = MaterialTheme.shapes.medium,
  ) {
    Column(
      modifier = Modifier.padding(14.dp),
      verticalArrangement = Arrangement.spacedBy(10.dp),
      content = content,
    )
  }
}

@Composable
fun StatusPill(
  text: String,
  color: Color,
  modifier: Modifier = Modifier,
) {
  Box(
    modifier = modifier
      .background(color.copy(alpha = 0.14f), RoundedCornerShape(6.dp))
      .border(1.dp, color.copy(alpha = 0.45f), RoundedCornerShape(6.dp))
      .padding(horizontal = 8.dp, vertical = 4.dp),
    contentAlignment = Alignment.Center,
  ) {
    Text(
      text = text,
      style = MaterialTheme.typography.labelSmall,
      color = color,
      fontWeight = FontWeight.SemiBold,
    )
  }
}

@Composable
fun MetricBox(
  label: String,
  value: String,
  accent: Color,
  modifier: Modifier = Modifier,
) {
  Column(
    modifier = modifier
      .background(VantaCharcoal900, RoundedCornerShape(10.dp))
      .border(1.dp, VantaCharcoal600, RoundedCornerShape(10.dp))
      .padding(12.dp),
    verticalArrangement = Arrangement.spacedBy(4.dp),
  ) {
    Text(
      text = label,
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    Text(
      text = value,
      style = MaterialTheme.typography.titleLarge,
      color = accent,
    )
  }
}

@Composable
fun AnimatedTopologyCanvas(
  localIp: String,
  gatewayIp: String,
  hosts: List<DiscoveredHostEntity>,
  isScanning: Boolean,
  modifier: Modifier = Modifier,
) {
  val transition = rememberInfiniteTransition(label = "topology_pulse")
  val pulse by transition.animateFloat(
    initialValue = 0f,
    targetValue = 1f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = if (isScanning) 1400 else 3200, easing = LinearEasing),
      repeatMode = RepeatMode.Restart,
    ),
    label = "pulse_radius",
  )

  Box(
    modifier = modifier
      .fillMaxWidth()
      .height(170.dp)
      .background(VantaBlack, RoundedCornerShape(12.dp))
      .border(1.dp, BloodRed.copy(alpha = 0.4f), RoundedCornerShape(12.dp))
      .padding(10.dp),
  ) {
    Canvas(modifier = Modifier.fillMaxSize()) {
      val center = Offset(size.width * 0.5f, size.height * 0.5f)
      val maxRadius = (minOf(size.width, size.height) * 0.44f)

      // Radar rings
      drawCircle(
        color = VantaCharcoal600.copy(alpha = 0.55f),
        radius = maxRadius * 0.55f,
        center = center,
        style = Stroke(width = 1.5f),
      )
      drawCircle(
        color = VantaCharcoal600.copy(alpha = 0.45f),
        radius = maxRadius,
        center = center,
        style = Stroke(width = 1.5f),
      )

      // Animated sweep ring
      drawCircle(
        color = BloodRedBright.copy(alpha = (1f - pulse) * if (isScanning) 0.7f else 0.35f),
        radius = (maxRadius * pulse).coerceAtLeast(8f),
        center = center,
        style = Stroke(width = if (isScanning) 3f else 1.5f),
      )

      val displayedHosts = hosts.take(8)
      val dashEffect = PathEffect.dashPathEffect(floatArrayOf(8f, 6f), 0f)
      displayedHosts.forEachIndexed { idx, host ->
        val angle = (2.0 * PI * idx) / displayedHosts.size.coerceAtLeast(1) - PI / 2.0
        val dist = if (host.isGateway) maxRadius * 0.58f else maxRadius * 0.92f
        val nodeOffset = Offset(
          x = center.x + (cos(angle) * dist).toFloat(),
          y = center.y + (sin(angle) * dist).toFloat(),
        )
        val nodeColor = when {
          host.isGateway -> AmberWarn
          host.openHintPorts.isNotBlank() -> BloodRedBright
          else -> TerminalGreen
        }
        drawLine(
          color = nodeColor.copy(alpha = 0.55f),
          start = center,
          end = nodeOffset,
          strokeWidth = 2f,
          pathEffect = dashEffect,
        )
        drawCircle(color = nodeColor, radius = 9f, center = nodeOffset)
        drawCircle(color = VantaBlack, radius = 4f, center = nodeOffset)
      }

      // Local device core node
      drawCircle(color = CyberCyan, radius = 12f, center = center)
      drawCircle(color = VantaBlack, radius = 5f, center = center)
    }

    Row(
      modifier = Modifier
        .align(Alignment.BottomStart)
        .fillMaxWidth(),
      horizontalArrangement = Arrangement.SpaceBetween,
    ) {
      Text(
        text = "NODE: $localIp | GW: $gatewayIp",
        style = MaterialTheme.typography.labelSmall,
        color = CyberCyan,
      )
      Text(
        text = "${hosts.size} HOST(S)",
        style = MaterialTheme.typography.labelSmall,
        color = if (isScanning) BloodRedBright else TerminalGreen,
      )
    }
  }
}
