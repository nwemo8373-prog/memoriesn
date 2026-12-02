package com.example.data.repository

import android.content.Context
import android.net.Uri
import com.example.data.db.ApkReportEntity
import com.example.data.db.CapturedPacketEntity
import com.example.data.db.DiscoveredHostEntity
import com.example.data.db.MitmExchangeEntity
import com.example.data.db.PortResultEntity
import com.example.data.db.TerminalLogEntity
import com.example.data.db.VantaDatabase
import com.example.data.db.WebAuditEntity
import com.example.engine.ApkAnalyzerEngine
import com.example.engine.DeviceNetworkInfoProvider
import com.example.engine.DeviceNetworkSnapshot
import com.example.engine.IsolatedMitmLabEngine
import com.example.engine.MitmLabStatus
import com.example.engine.NetworkScanProgress
import com.example.engine.NetworkScannerEngine
import com.example.engine.PacketCaptureBus
import com.example.engine.PacketParser
import com.example.engine.PortScanProgress
import com.example.engine.PortScannerEngine
import com.example.engine.TerminalCommandIntent
import com.example.engine.VantaAiCommandEngine
import com.example.engine.WebSecurityAuditEngine
import com.example.firebase.CloudSyncRepository
import com.example.firebase.OperationLog
import com.example.firebase.SecurityReport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress

class VantaWorkbenchRepository(
  private val appContext: Context,
  private val db: VantaDatabase,
  private val cloudSync: CloudSyncRepository,
  val networkScanner: NetworkScannerEngine = NetworkScannerEngine(),
  val portScanner: PortScannerEngine = PortScannerEngine(),
  val mitmLab: IsolatedMitmLabEngine = IsolatedMitmLabEngine(),
  val webAuditor: WebSecurityAuditEngine = WebSecurityAuditEngine(),
  val apkAnalyzer: ApkAnalyzerEngine = ApkAnalyzerEngine(),
  val aiEngine: VantaAiCommandEngine = VantaAiCommandEngine(),
) {
  val hostsFlow: Flow<List<DiscoveredHostEntity>> = db.hostDao().observeHosts()
  val portsFlow: Flow<List<PortResultEntity>> = db.portDao().observePorts()
  val packetsFlow: Flow<List<CapturedPacketEntity>> = db.packetDao().observePackets()
  val mitmExchangesFlow: Flow<List<MitmExchangeEntity>> = db.mitmDao().observeExchanges()
  val webAuditsFlow: Flow<List<WebAuditEntity>> = db.webAuditDao().observeAudits()
  val apkReportsFlow: Flow<List<ApkReportEntity>> = db.apkReportDao().observeReports()
  val terminalLogsFlow: Flow<List<TerminalLogEntity>> = db.terminalLogDao().observeLogs()

  val mitmStatus: StateFlow<MitmLabStatus> = mitmLab.status
  val isVpnCapturing: StateFlow<Boolean> = PacketCaptureBus.isVpnCapturing

  fun observeCloudOperations(userId: String): Flow<List<OperationLog>> =
    cloudSync.observeOperations(userId)

  fun observeCloudReports(userId: String): Flow<List<SecurityReport>> =
    cloudSync.observeReports(userId)

  suspend fun getNetworkSnapshot(): DeviceNetworkSnapshot = withContext(Dispatchers.IO) {
    DeviceNetworkInfoProvider.captureSnapshot(appContext)
  }

  fun scanNetworkStream(cidr: String, snapshot: DeviceNetworkSnapshot): Flow<NetworkScanProgress> =
    networkScanner.scanCidrStream(
      cidrOrIp = cidr,
      gatewayIp = snapshot.gatewayIp,
      arpTable = snapshot.arpEntries,
      localIp = snapshot.activeIp,
    )

  suspend fun saveDiscoveredHosts(hosts: List<DiscoveredHostEntity>) {
    db.hostDao().upsertHosts(hosts)
  }

  suspend fun clearHosts() = db.hostDao().clearHosts()

  fun scanPortsStream(host: String, ports: List<Int>): Flow<PortScanProgress> =
    portScanner.scanPortsStream(targetHost = host, ports = ports)

  suspend fun savePortResults(host: String, results: List<PortResultEntity>) {
    db.portDao().clearPortsForHost(host)
    db.portDao().insertPorts(results)
  }

  suspend fun clearPorts() = db.portDao().clearAllPorts()

  suspend fun recordCapturedPacket(packet: CapturedPacketEntity) {
    db.packetDao().insertPacket(packet)
  }

  suspend fun importPcapUri(uri: Uri): Int = withContext(Dispatchers.IO) {
    val parsed = appContext.contentResolver.openInputStream(uri)?.use { stream ->
      PacketParser.parsePcapStream(stream)
    } ?: throw IllegalArgumentException("Cannot open selected .pcap file.")
    if (parsed.isNotEmpty()) {
      db.packetDao().insertPackets(parsed)
    }
    parsed.size
  }

  suspend fun clearPackets() = db.packetDao().clearPackets()

  fun startMitmLab(): MitmLabStatus = mitmLab.startLab()
  fun stopMitmLab() = mitmLab.stopLab()

  suspend fun executeMitmExchange(
    mode: String,
    method: String,
    path: String,
    body: String,
    rule: String,
  ): MitmExchangeEntity {
    val exchange = mitmLab.executeExchange(mode, method, path, body, rule)
    db.mitmDao().insertExchange(exchange)
    return exchange
  }

  suspend fun clearMitmExchanges() = db.mitmDao().clearExchanges()

  suspend fun runWebAudit(url: String): WebAuditEntity {
    val audit = webAuditor.auditUrl(url)
    db.webAuditDao().insertAudit(audit)
    return audit
  }

  suspend fun clearWebAudits() = db.webAuditDao().clearAudits()

  suspend fun inspectDnsDomain(domain: String): String = withContext(Dispatchers.IO) {
    val clean = domain.trim()
      .removePrefix("https://")
      .removePrefix("http://")
      .substringBefore('/')
    require(clean.isNotBlank()) { "Domain name cannot be empty." }
    val addrs = InetAddress.getAllByName(clean)
    val lines = addrs.map { addr ->
      "${addr.hostAddress} (canonical: ${addr.canonicalHostName})"
    }
    "DNS Resolution for $clean:\n" + lines.joinToString("\n")
  }

  suspend fun analyzeApkUri(uri: Uri, displayName: String): ApkReportEntity {
    val report = apkAnalyzer.analyzeApkUri(appContext, uri, displayName)
    db.apkReportDao().insertReport(report)
    return report
  }

  suspend fun analyzeSelfPackage(): ApkReportEntity {
    val report = apkAnalyzer.analyzeInstalledPackage(appContext, appContext.packageName)
    db.apkReportDao().insertReport(report)
    return report
  }

  suspend fun clearApkReports() = db.apkReportDao().clearReports()

  suspend fun appendTerminalLog(source: String, command: String, output: String, isError: Boolean = false) {
    db.terminalLogDao().insertLog(
      TerminalLogEntity(
        source = source,
        command = command,
        output = output,
        isError = isError,
      )
    )
  }

  suspend fun clearTerminalLogs() = db.terminalLogDao().clearLogs()

  suspend fun routeTerminalCommand(input: String, activeCidr: String): Result<Pair<TerminalCommandIntent, String>> =
    aiEngine.routeNaturalLanguageCommand(input, activeCidr)

  suspend fun askAiAnalysis(title: String, factualOutput: String, languageHint: String = "Arabic"): Result<String> =
    aiEngine.interpretRealOutput(title, factualOutput, languageHint)

  suspend fun startCloudOperation(toolType: String, target: String, summary: String): Result<String> =
    cloudSync.createOperation(
      toolType = toolType,
      target = target,
      summary = summary,
      status = "RUNNING",
      findingsCount = 0L,
      severity = "INFO",
    )

  suspend fun finishCloudOperation(
    operationId: String?,
    status: String,
    summary: String,
    findingsCount: Int,
    severity: String,
  ): Result<Unit> {
    if (operationId.isNullOrBlank()) return Result.success(Unit)
    return cloudSync.completeOperation(
      operationId = operationId,
      status = status,
      summary = summary,
      findingsCount = findingsCount.toLong(),
      severity = severity,
    )
  }

  suspend fun deleteCloudOperation(operationId: String): Result<Unit> =
    cloudSync.deleteOperation(operationId)

  suspend fun saveCloudReport(
    title: String,
    toolType: String,
    target: String,
    riskScore: Int,
    content: String,
  ): Result<String> = cloudSync.saveReport(title, toolType, target, riskScore.toLong(), content)

  suspend fun deleteCloudReport(reportId: String): Result<Unit> =
    cloudSync.deleteReport(reportId)

  fun buildExportJson(
    hosts: List<DiscoveredHostEntity>,
    ports: List<PortResultEntity>,
    packets: List<CapturedPacketEntity>,
    mitm: List<MitmExchangeEntity>,
    webAudits: List<WebAuditEntity>,
    apkReports: List<ApkReportEntity>,
  ): String {
    val root = JSONObject()
    root.put("toolkit", "VANTA HACKER X")
    root.put("exportedAtMs", System.currentTimeMillis())

    root.put("hosts", JSONArray().apply {
      hosts.forEach { h ->
        put(JSONObject().apply {
          put("ip", h.ipAddress)
          put("hostname", h.hostname)
          put("mac", h.macAddress)
          put("latencyMs", h.latencyMs)
          put("isGateway", h.isGateway)
        })
      }
    })

    root.put("openPorts", JSONArray().apply {
      ports.filter { it.state == "OPEN" }.forEach { p ->
        put(JSONObject().apply {
          put("host", p.targetHost)
          put("port", p.port)
          put("service", p.serviceName)
          put("banner", p.banner)
          put("latencyMs", p.latencyMs)
        })
      }
    })

    root.put("packetsCount", packets.size)
    root.put("mitmExchangesCount", mitm.size)
    root.put("webAuditsCount", webAudits.size)
    root.put("apkReportsCount", apkReports.size)
    return root.toString(2)
  }
}
