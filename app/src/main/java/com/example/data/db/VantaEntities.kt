package com.example.data.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "discovered_hosts")
data class DiscoveredHostEntity(
  @PrimaryKey val ipAddress: String,
  val hostname: String,
  val macAddress: String,
  val interfaceName: String,
  val latencyMs: Long,
  val isGateway: Boolean,
  val isReachable: Boolean,
  val openHintPorts: String,
  val discoveredAt: Long = System.currentTimeMillis(),
)

@Entity(tableName = "port_results")
data class PortResultEntity(
  @PrimaryKey(autoGenerate = true) val id: Long = 0,
  val targetHost: String,
  val port: Int,
  val protocol: String,
  val state: String, // OPEN, CLOSED, TIMEOUT
  val serviceName: String,
  val banner: String,
  val latencyMs: Long,
  val scannedAt: Long = System.currentTimeMillis(),
)

@Entity(tableName = "captured_packets")
data class CapturedPacketEntity(
  @PrimaryKey(autoGenerate = true) val id: Long = 0,
  val timestampMs: Long,
  val sourceMode: String, // VPN_TUN, PCAP_IMPORT, LAB_TAP
  val protocol: String, // TCP, UDP, DNS, HTTP, TLS, ICMP, OTHER
  val sourceIp: String,
  val sourcePort: Int,
  val destIp: String,
  val destPort: Int,
  val lengthBytes: Int,
  val infoSummary: String,
  val payloadPreview: String,
  val hexDump: String,
)

@Entity(tableName = "mitm_exchanges")
data class MitmExchangeEntity(
  @PrimaryKey(autoGenerate = true) val id: Long = 0,
  val timestampMs: Long,
  val mode: String, // PLAINTEXT_HTTP, STRICT_TLS
  val ruleApplied: String, // OBSERVE, INJECT_HEADER, TAMPER_BODY
  val method: String,
  val url: String,
  val requestHeaders: String,
  val requestBody: String,
  val responseCode: Int,
  val responseHeaders: String,
  val responseBody: String,
  val intercepted: Boolean,
  val modified: Boolean,
  val tlsBlocked: Boolean,
  val latencyMs: Long,
  val notes: String,
)

@Entity(tableName = "web_audits")
data class WebAuditEntity(
  @PrimaryKey(autoGenerate = true) val id: Long = 0,
  val targetUrl: String,
  val resolvedIps: String,
  val httpStatus: Int,
  val tlsVersion: String,
  val certSubject: String,
  val certIssuer: String,
  val certExpiry: String,
  val missingHeaders: String,
  val presentHeaders: String,
  val findingsSummary: String,
  val riskScore: Int,
  val auditedAt: Long = System.currentTimeMillis(),
)

@Entity(tableName = "apk_reports")
data class ApkReportEntity(
  @PrimaryKey(autoGenerate = true) val id: Long = 0,
  val displayName: String,
  val packageName: String,
  val versionName: String,
  val versionCode: Long,
  val minSdk: Int,
  val targetSdk: Int,
  val sha256Hash: String,
  val certSha256: String,
  val certSubject: String,
  val permissionsCount: Int,
  val highRiskPermissions: String,
  val flagsSummary: String,
  val riskScore: Int,
  val analyzedAt: Long = System.currentTimeMillis(),
)

@Entity(tableName = "terminal_logs")
data class TerminalLogEntity(
  @PrimaryKey(autoGenerate = true) val id: Long = 0,
  val timestampMs: Long = System.currentTimeMillis(),
  val source: String, // USER, SYSTEM, TOOL, AI
  val command: String,
  val output: String,
  val isError: Boolean = false,
)
