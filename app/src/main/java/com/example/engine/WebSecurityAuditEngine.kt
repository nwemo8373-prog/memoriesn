package com.example.engine

import com.example.data.db.WebAuditEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.InetAddress
import java.net.URL
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit

class WebSecurityAuditEngine {

  private val client = OkHttpClient.Builder()
    .connectTimeout(8, TimeUnit.SECONDS)
    .readTimeout(8, TimeUnit.SECONDS)
    .followRedirects(true)
    .build()

  suspend fun auditUrl(rawUrl: String): WebAuditEntity = withContext(Dispatchers.IO) {
    val normalized = normalizeUrl(rawUrl)
    val urlObj = URL(normalized)
    val host = urlObj.host
    require(host.isNotBlank()) { "Invalid target URL host." }

    val resolvedIps = try {
      InetAddress.getAllByName(host).mapNotNull { it.hostAddress }.distinct().joinToString(", ")
    } catch (e: Exception) {
      throw IllegalArgumentException("DNS resolution failed for $host: ${e.message}")
    }

    val request = Request.Builder()
      .url(normalized)
      .header("User-Agent", "VantaHackerX-SecurityAudit/1.0")
      .get()
      .build()

    client.newCall(request).execute().use { response ->
      val headers = response.headers
      val requiredSecurityHeaders = listOf(
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
      )

      val present = mutableListOf<String>()
      val missing = mutableListOf<String>()
      for (h in requiredSecurityHeaders) {
        val valStr = headers[h]
        if (!valStr.isNullOrBlank()) present += "$h: $valStr"
        else missing += h
      }

      val findings = mutableListOf<String>()
      var riskScore = 0

      if (!normalized.startsWith("https://", ignoreCase = true)) {
        findings += "HIGH: Target uses unencrypted HTTP instead of HTTPS."
        riskScore += 35
      }

      val handshake = response.handshake
      val tlsVersion = handshake?.tlsVersion?.javaName ?: if (normalized.startsWith("https://")) "UNKNOWN" else "NONE (HTTP)"
      val cert = handshake?.peerCertificates?.firstOrNull() as? X509Certificate
      val certSubject = cert?.subjectX500Principal?.name ?: "N/A"
      val certIssuer = cert?.issuerX500Principal?.name ?: "N/A"
      val certExpiry = cert?.notAfter?.toString() ?: "N/A"

      if (tlsVersion.contains("1.0") || tlsVersion.contains("1.1")) {
        findings += "HIGH: Legacy TLS version negotiated ($tlsVersion)."
        riskScore += 25
      }

      riskScore += (missing.size * 8).coerceAtMost(40)
      if (missing.isNotEmpty()) {
        findings += "MEDIUM: Missing HTTP security headers (${missing.joinToString(", ")})."
      }

      val serverHeader = headers["Server"]
      val poweredBy = headers["X-Powered-By"]
      if (!serverHeader.isNullOrBlank() || !poweredBy.isNullOrBlank()) {
        findings += "LOW: Server technology banner exposed (${listOfNotNull(serverHeader, poweredBy).joinToString(" / ")})."
        riskScore += 8
      }

      val setCookies = headers.values("Set-Cookie")
      for (cookie in setCookies) {
        val lower = cookie.lowercase()
        if (!lower.contains("httponly") || !lower.contains("secure")) {
          findings += "MEDIUM: Cookie missing HttpOnly or Secure attribute."
          riskScore += 10
          break
        }
      }

      // Passive metadata checks: robots.txt and security.txt
      val robotsStatus = checkAuxiliaryPath("${urlObj.protocol}://${urlObj.authority}/robots.txt")
      val securityTxtStatus = checkAuxiliaryPath("${urlObj.protocol}://${urlObj.authority}/.well-known/security.txt")
      findings += "INFO: /robots.txt -> HTTP $robotsStatus, /.well-known/security.txt -> HTTP $securityTxtStatus"

      WebAuditEntity(
        targetUrl = normalized,
        resolvedIps = resolvedIps,
        httpStatus = response.code,
        tlsVersion = tlsVersion,
        certSubject = certSubject.take(200),
        certIssuer = certIssuer.take(200),
        certExpiry = certExpiry,
        missingHeaders = missing.joinToString(", ").ifBlank { "None" },
        presentHeaders = present.joinToString("\n").ifBlank { "None" },
        findingsSummary = findings.joinToString("\n"),
        riskScore = riskScore.coerceIn(0, 100),
      )
    }
  }

  private fun checkAuxiliaryPath(url: String): String {
    return try {
      val req = Request.Builder().url(url).head().build()
      client.newCall(req).execute().use { it.code.toString() }
    } catch (_: Exception) {
      "ERR"
    }
  }

  fun normalizeUrl(raw: String): String {
    val trimmed = raw.trim()
    require(trimmed.isNotBlank()) { "Target URL cannot be empty." }
    return if (trimmed.startsWith("http://", ignoreCase = true) || trimmed.startsWith("https://", ignoreCase = true)) {
      trimmed
    } else {
      "https://$trimmed"
    }
  }
}
