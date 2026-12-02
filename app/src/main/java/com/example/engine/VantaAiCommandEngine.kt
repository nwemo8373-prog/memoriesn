package com.example.engine

import android.util.Log
import com.google.firebase.Firebase
import com.google.firebase.ai.ai
import com.google.firebase.ai.type.Schema
import com.google.firebase.ai.type.generationConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import org.json.JSONObject

sealed interface TerminalCommandIntent {
  data class ScanNetwork(val cidr: String?) : TerminalCommandIntent
  data class ScanPorts(val host: String, val portsSpec: String?) : TerminalCommandIntent
  data object CaptureTestTraffic : TerminalCommandIntent
  data object AnalyzePackets : TerminalCommandIntent
  data class InspectDns(val domain: String) : TerminalCommandIntent
  data class CheckWebsite(val url: String) : TerminalCommandIntent
  data object AnalyzeApk : TerminalCommandIntent
  data object GenerateReport : TerminalCommandIntent
  data class MitmExchange(val rule: String) : TerminalCommandIntent
  data object Help : TerminalCommandIntent
  data class AiResponseOnly(val explanation: String) : TerminalCommandIntent
}

class VantaAiCommandEngine {

  companion object {
    private const val TAG = "VantaAiEngine"
    private const val MODEL_NAME = "gemini-3.8-flash"
  }

  private val routerSchema = Schema.obj(
    properties = mapOf(
      "action" to Schema.enumeration(
        values = listOf(
          "SCAN_NETWORK",
          "SCAN_PORTS",
          "CAPTURE_TEST_TRAFFIC",
          "ANALYZE_PACKETS",
          "INSPECT_DNS",
          "CHECK_WEBSITE",
          "ANALYZE_APK",
          "MITM_LAB",
          "GENERATE_REPORT",
          "EXPLAIN_ONLY",
        ),
        description = "Exact toolkit action matching user intent",
      ),
      "target" to Schema.string(
        description = "Target IP, CIDR, hostname, or URL if specified",
        nullable = true,
      ),
      "option" to Schema.string(
        description = "Ports specification or MITM rule (OBSERVE, INJECT_HEADER, TAMPER_BODY)",
        nullable = true,
      ),
      "reply" to Schema.string(
        description = "Brief technical note in the user's language WITHOUT claiming execution already happened",
      ),
    ),
    optionalProperties = listOf("target", "option"),
  )

  private val routerModel by lazy {
    Firebase.ai.generativeModel(
      modelName = MODEL_NAME,
      generationConfig = generationConfig {
        responseMimeType = "application/json"
        responseSchema = routerSchema
      },
    )
  }

  private val analystModel by lazy {
    Firebase.ai.generativeModel(modelName = MODEL_NAME)
  }

  fun parseStructuredCommand(input: String): TerminalCommandIntent? {
    val clean = input.trim()
    if (clean.isEmpty()) return null
    val lower = clean.lowercase()

    return when {
      lower == "help" || lower == "?" || lower == "مساعدة" -> TerminalCommandIntent.Help
      lower == "scan network" || lower == "discover devices" -> TerminalCommandIntent.ScanNetwork(null)
      lower.startsWith("scan network ") ->
        TerminalCommandIntent.ScanNetwork(clean.substringAfter("scan network ").trim())
      lower.startsWith("scan ports ") -> {
        val rest = clean.substringAfter("scan ports ").trim().split(Regex("\\s+"))
        val host = rest.firstOrNull().orEmpty()
        val ports = rest.getOrNull(1)
        if (host.isNotBlank()) TerminalCommandIntent.ScanPorts(host, ports) else null
      }
      lower == "capture test traffic" -> TerminalCommandIntent.CaptureTestTraffic
      lower == "analyze packets" -> TerminalCommandIntent.AnalyzePackets
      lower.startsWith("inspect dns ") ->
        TerminalCommandIntent.InspectDns(clean.substringAfter("inspect dns ").trim())
      lower.startsWith("check website security ") ->
        TerminalCommandIntent.CheckWebsite(clean.substringAfter("check website security ").trim())
      lower.startsWith("check website ") ->
        TerminalCommandIntent.CheckWebsite(clean.substringAfter("check website ").trim())
      lower == "analyze apk" -> TerminalCommandIntent.AnalyzeApk
      lower == "generate report" -> TerminalCommandIntent.GenerateReport
      lower.startsWith("mitm lab") -> {
        val rule = clean.substringAfter("mitm lab", "").trim().uppercase()
          .let { if (it in listOf("OBSERVE", "INJECT_HEADER", "TAMPER_BODY")) it else "INJECT_HEADER" }
        TerminalCommandIntent.MitmExchange(rule)
      }
      else -> null
    }
  }

  suspend fun routeNaturalLanguageCommand(
    userPrompt: String,
    activeCidr: String,
  ): Result<Pair<TerminalCommandIntent, String>> {
    parseStructuredCommand(userPrompt)?.let { direct ->
      return Result.success(direct to "Deterministic parser matched command.")
    }

    val systemPrompt = """
      You are the command router for VANTA HACKER X, an authorized Android network & security diagnostics workbench.
      Active local subnet CIDR: $activeCidr
      Convert the operator's Arabic or English input into ONE structured tool action.
      CRITICAL RULE: Never claim a scan, capture, or check has been executed yet—only state what tool is being dispatched.
      User input: $userPrompt
    """.trimIndent()

    return try {
      val response = withTimeout(60_000L) {
        routerModel.generateContent(systemPrompt)
      }
      val jsonText = response.text
        ?: return Result.failure(IllegalStateException("Gemini returned an empty response."))
      val json = JSONObject(jsonText)
      val action = json.optString("action", "EXPLAIN_ONLY")
      val target = json.optString("target", "").takeIf { it.isNotBlank() && it != "null" }
      val option = json.optString("option", "").takeIf { it.isNotBlank() && it != "null" }
      val reply = json.optString("reply", "Dispatching command...")

      val intent = when (action) {
        "SCAN_NETWORK" -> TerminalCommandIntent.ScanNetwork(target)
        "SCAN_PORTS" -> TerminalCommandIntent.ScanPorts(target ?: "127.0.0.1", option)
        "CAPTURE_TEST_TRAFFIC" -> TerminalCommandIntent.CaptureTestTraffic
        "ANALYZE_PACKETS" -> TerminalCommandIntent.AnalyzePackets
        "INSPECT_DNS" -> TerminalCommandIntent.InspectDns(target ?: "example.com")
        "CHECK_WEBSITE" -> TerminalCommandIntent.CheckWebsite(target ?: "https://example.com")
        "ANALYZE_APK" -> TerminalCommandIntent.AnalyzeApk
        "MITM_LAB" -> TerminalCommandIntent.MitmExchange(option ?: "INJECT_HEADER")
        "GENERATE_REPORT" -> TerminalCommandIntent.GenerateReport
        else -> TerminalCommandIntent.AiResponseOnly(reply)
      }
      Result.success(intent to reply)
    } catch (e: TimeoutCancellationException) {
      Log.e(TAG, "Gemini command routing timed out", e)
      Result.failure(Exception("Gemini request timed out after 60s."))
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      Log.e(TAG, "Gemini command routing failed", e)
      Result.failure(e)
    }
  }

  suspend fun interpretRealOutput(
    contextTitle: String,
    factualResult: String,
    languageHint: String = "Arabic",
  ): Result<String> {
    val prompt = """
      You are the VANTA HACKER X security analyst.
      Respond concisely in $languageHint with technical precision.
      Analyze ONLY the confirmed factual backend output below. Do NOT invent ports, IPs, CVEs, or findings not present in the output.
      Provide: 1) Key observations, 2) Risk assessment, 3) Defensive remediation steps.

      Module: $contextTitle
      Confirmed Backend Output:
      ${factualResult.take(6000)}
    """.trimIndent()

    return try {
      val response = withTimeout(60_000L) {
        analystModel.generateContent(prompt)
      }
      val text = response.text?.trim()
      if (!text.isNullOrBlank()) Result.success(text)
      else Result.failure(IllegalStateException("Gemini returned an empty analysis."))
    } catch (e: TimeoutCancellationException) {
      Log.e(TAG, "Gemini analysis timed out", e)
      Result.failure(Exception("Gemini analysis timed out after 60s."))
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      Log.e(TAG, "Gemini analysis failed", e)
      Result.failure(e)
    }
  }
}
