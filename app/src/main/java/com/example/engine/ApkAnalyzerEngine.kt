package com.example.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import com.example.data.db.ApkReportEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipFile

class ApkAnalyzerEngine {

  private val sensitivePermissions = setOf(
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.READ_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
  )

  suspend fun analyzeApkUri(context: Context, uri: Uri, displayName: String): ApkReportEntity =
    withContext(Dispatchers.IO) {
      val tempFile = File.createTempFile("vanta_inspect_", ".apk", context.cacheDir)
      try {
        context.contentResolver.openInputStream(uri)?.use { input ->
          tempFile.outputStream().use { out -> input.copyTo(out) }
        } ?: throw IllegalArgumentException("Unable to read selected APK file.")
        analyzeApkFile(context, tempFile, displayName)
      } finally {
        tempFile.delete()
      }
    }

  suspend fun analyzeInstalledPackage(context: Context, packageName: String): ApkReportEntity =
    withContext(Dispatchers.IO) {
      val pm = context.packageManager
      val appInfo = pm.getApplicationInfo(packageName, 0)
      val apkFile = File(appInfo.sourceDir)
      analyzeApkFile(context, apkFile, "$packageName (Installed)")
    }

  @Suppress("DEPRECATION")
  fun analyzeApkFile(context: Context, apkFile: File, displayName: String): ApkReportEntity {
    require(apkFile.exists() && apkFile.length() > 0L) { "APK file does not exist or is empty." }

    val sha256 = sha256Hex(apkFile.readBytes())
    val pm = context.packageManager
    val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
    } else {
      PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNATURES
    }

    val pkgInfo = pm.getPackageArchiveInfo(apkFile.absolutePath, flags)
    val appInfo = pkgInfo?.applicationInfo?.apply {
      sourceDir = apkFile.absolutePath
      publicSourceDir = apkFile.absolutePath
    }

    val packageName = pkgInfo?.packageName ?: "unknown.package"
    val versionName = pkgInfo?.versionName ?: "N/A"
    val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      pkgInfo?.longVersionCode ?: 0L
    } else {
      pkgInfo?.versionCode?.toLong() ?: 0L
    }
    val minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) appInfo?.minSdkVersion ?: 0 else 0
    val targetSdk = appInfo?.targetSdkVersion ?: 0

    val requestedPerms = pkgInfo?.requestedPermissions?.toList().orEmpty()
    val flaggedPerms = requestedPerms.filter { it in sensitivePermissions }

    var dexCount = 0
    val abis = linkedSetOf<String>()
    var hasManifest = false
    ZipFile(apkFile).use { zip ->
      val entries = zip.entries()
      while (entries.hasMoreElements()) {
        val entry = entries.nextElement()
        val name = entry.name
        if (name == "AndroidManifest.xml") hasManifest = true
        if (name.startsWith("classes") && name.endsWith(".dex")) dexCount++
        if (name.startsWith("lib/") && name.count { it == '/' } >= 2) {
          abis += name.split('/')[1]
        }
      }
    }

    val sigBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      pkgInfo?.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
    } else {
      pkgInfo?.signatures?.firstOrNull()?.toByteArray()
    }

    var certSubject = "No signing certificate parsed"
    var certSha256 = "N/A"
    if (sigBytes != null) {
      certSha256 = sha256Hex(sigBytes)
      try {
        val cf = CertificateFactory.getInstance("X.509")
        val cert = cf.generateCertificate(ByteArrayInputStream(sigBytes)) as? X509Certificate
        if (cert != null) {
          certSubject = cert.subjectX500Principal.name
        }
      } catch (_: Exception) {
      }
    }

    val indicators = mutableListOf<String>()
    var riskScore = 0

    val isDebuggable = (appInfo?.flags ?: 0) and ApplicationInfo.FLAG_DEBUGGABLE != 0
    if (isDebuggable) {
      indicators += "HIGH: FLAG_DEBUGGABLE is enabled in manifest."
      riskScore += 30
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M &&
      ((appInfo?.flags ?: 0) and (1 shl 27)) != 0 // FLAG_USES_CLEARTEXT_TRAFFIC
    ) {
      indicators += "MEDIUM: usesCleartextTraffic is enabled."
      riskScore += 15
    }
    if (flaggedPerms.isNotEmpty()) {
      indicators += "MEDIUM: ${flaggedPerms.size} high-privilege permission(s) declared."
      riskScore += (flaggedPerms.size * 10).coerceAtMost(45)
    }
    if (!hasManifest) {
      indicators += "HIGH: Missing AndroidManifest.xml in archive."
      riskScore += 25
    }
    indicators += "INFO: $dexCount DEX file(s), ABIs: ${abis.joinToString(", ").ifBlank { "pure-dex" }}"

    return ApkReportEntity(
      displayName = displayName,
      packageName = packageName,
      versionName = versionName,
      versionCode = versionCode,
      minSdk = minSdk,
      targetSdk = targetSdk,
      sha256Hash = sha256,
      certSha256 = certSha256,
      certSubject = certSubject.take(180),
      permissionsCount = requestedPerms.size,
      highRiskPermissions = flaggedPerms.joinToString("\n").ifBlank { "None" },
      flagsSummary = indicators.joinToString("\n"),
      riskScore = riskScore.coerceIn(0, 100),
    )
  }

  private fun sha256Hex(bytes: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
    return digest.joinToString("") { "%02x".format(it) }
  }
}
