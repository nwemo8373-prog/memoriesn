package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val VantaDarkColorScheme = darkColorScheme(
  primary = BloodRedBright,
  onPrimary = TextWhite,
  primaryContainer = BloodRedContainer,
  onPrimaryContainer = BloodRedBright,
  secondary = TerminalGreen,
  onSecondary = VantaBlack,
  secondaryContainer = TerminalGreenContainer,
  onSecondaryContainer = TerminalGreen,
  tertiary = AmberWarn,
  onTertiary = VantaBlack,
  tertiaryContainer = AmberWarnContainer,
  onTertiaryContainer = AmberWarn,
  error = BloodRedBright,
  onError = TextWhite,
  errorContainer = BloodRedDim,
  onErrorContainer = TextWhite,
  background = VantaBlack,
  onBackground = TextWhite,
  surface = VantaCharcoal900,
  onSurface = TextWhite,
  surfaceVariant = VantaCharcoal800,
  onSurfaceVariant = TextGray,
  surfaceContainerLow = VantaCharcoal900,
  surfaceContainer = VantaCharcoal800,
  surfaceContainerHigh = VantaCharcoal700,
  outline = VantaCharcoal600,
)

private val VantaLightColorScheme = lightColorScheme(
  primary = LightRedPrimary,
  onPrimary = LightSurface,
  primaryContainer = LightSurfaceVar,
  onPrimaryContainer = LightRedPrimary,
  background = LightBg,
  onBackground = LightTextPrimary,
  surface = LightSurface,
  onSurface = LightTextPrimary,
  surfaceVariant = LightSurfaceVar,
  onSurfaceVariant = LightTextSecondary,
)

val VantaShapes = Shapes(
  small = RoundedCornerShape(6.dp),
  medium = RoundedCornerShape(12.dp),
  large = RoundedCornerShape(16.dp),
)

@Composable
fun VantaTheme(
  darkTheme: Boolean = true,
  content: @Composable () -> Unit,
) {
  val colorScheme = if (darkTheme) VantaDarkColorScheme else VantaLightColorScheme
  MaterialTheme(
    colorScheme = colorScheme,
    typography = NetPulseTypography,
    shapes = VantaShapes,
    content = content,
  )
}
