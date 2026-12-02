package com.example.ui.viewmodel

import android.net.Uri
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.db.ApkReportEntity
import com.example.data.db.CapturedPacketEntity
import com.example.data.db.DiscoveredHostEntity
import com.example.data.db.MitmExchangeEntity
import com.example.data.db.PortResultEntity
import com.example.data.db.TerminalLogEntity
import com.example.data.db.WebAuditEntity
import com.example.data.repository.VantaWorkbenchRepository
import com.example.engine.DeviceNetworkSnapshot
import com.example.engine.MitmLabStatus
import com.example.engine.PacketCaptureBus
import com.example.engine.PortScannerEngine
import com.example.engine.TerminalCommandIntent
import com.example.firebase.OperationLog
import com.example.firebase.SecurityReport
import com.google.firebase.firestore.FirebaseFirestoreException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

sealed interface CloudUiState<out T> {
  data object Loading : CloudUiState<Nothing>
  data class Success<T>(val data: T) : CloudUiState<T>
  data class Error(val message: String) : CloudUiState<Nothing>
}

data class ActiveScanProgress(
  val isScanning: Boolean = false,
  val scanned: Int = 0,
  val total: Int = 0,
  val currentItem: String = "",
  val error: String? = null,
)

data class VantaWorkbenchUiState(
  val networkSnapshot: DeviceNetworkSnapshot? = null,
  val cidrInput: String = "",
  val portTargetInput: String = "127.0.0.1",
  val customPortsInput: String = "21,22,53,80,443,3306,8080,8443",
  val netScanProgress: ActiveScanProgress = ActiveScanProgress(),
  val portScanProgress: ActiveScanProgress = ActiveScanProgress(),
  val selectedPacketFilter: String = "ALL",
  val packetSearchQuery: String = "",
  val selectedPacket: CapturedPacketEntity? = null,
  val mitmMode: String = "PLAINTEXT_HTTP",
  val mitmRule: String = "INJECT_HEADER",
  val mitmMethod: String = "POST",
  val mitmPath: String = "/api/session",
  val mitmRequestBody: String = """{"operator":"vanta","probe":"loopback-check"}""",
  val isMitmExecuting: Boolean = false,
  val webUrlInput: String = "https://example.com",
  val isWebAuditing: Boolean = false,
  val webAuditError: String? = null,
  val isApkAnalyzing: Boolean = false,
  val apkError: String? = null,
  val terminalInput: String = "",
  val isTerminalBusy: Boolean = false,
  val aiAnalysisResult: String? = null,
  val aiAnalysisError: String? = null,
  val isAiAnalyzing: Boolean = false,
  val statusBanner: String? = null,
)

class VantaViewModel(
  private val repo: VantaWorkbenchRepository,
  private val currentUserId: String,
) : ViewModel() {

  companion object {
    private const val TAG = "VantaViewModel"
    private const val STOP_TIMEOUT_MS = 5000L
  }

  private val _uiState = MutableStateFlow(VantaWorkbenchUiState())
  val uiState: StateFlow<VantaWorkbenchUiState> = _uiState.asStateFlow()

  val hosts: StateFlow<List<DiscoveredHostEntity>> = repo.hostsFlow.stateIn(
    viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), emptyList()
  )
  val ports: StateFlow<List<PortResultEntity>> = repo.portsFlow.stateIn(
    viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), emptyList()
  )
  val packets: StateFlow<List<CapturedPacketEntity>> = repo.packetsFlow.stateIn(
    viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), emptyList()
  )
  val mitmExchanges: StateFlow<List<MitmExchangeEntity>> = repo.mitmExchangesFlow.stateIn(
    viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), emptyList()
  )
  val webAudits: StateFlow<List<WebAuditEntity>> = repo.webAuditsFlow.stateIn(
    viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), emptyList()
  )
  val apkReports: StateFlow<List<ApkReportEntity>> = repo.apkReportsFlow.stateIn(
    viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), emptyList()
  )
  val terminalLogs: StateFlow<List<TerminalLogEntity>> = repo.terminalLogsFlow.stateIn(
    viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), emptyList()
  )

  val mitmStatus: StateFlow<MitmLabStatus> = repo.mitmStatus
  val isVpnCapturing: StateFlow<Boolean> = repo.isVpnCapturing

  val cloudOperations: StateFlow<CloudUiState<List<OperationLog>>> = repo.observeCloudOperations(currentUserId)
    .map<List<OperationLog>, CloudUiState<List<OperationLog>>> { CloudUiState.Success(it) }
    .catch { error ->
      val fsErr = generateSequence(error) { it.cause }.filterIsInstance<FirebaseFirestoreException>().firstOrNull()
      if (fsErr == null && error is CancellationException) throw error
      val root = fsErr ?: error
      Log.w(TAG, "Error observing cloud operations", root)
      emit(CloudUiState.Error(root.message ?: "Failed to sync cloud operations"))
    }
    .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), CloudUiState.Loading)

  val cloudReports: StateFlow<CloudUiState<List<SecurityReport>>> = repo.observeCloudReports(currentUserId)
    .map<List<SecurityReport>, CloudUiState<List<SecurityReport>>> { CloudUiState.Success(it) }
    .catch { error ->
      val fsErr = generateSequence(error) { it.cause }.filterIsInstance<FirebaseFirestoreException>().firstOrNull()
      if (fsErr == null && error is CancellationException) throw error
      val root = fsErr ?: error
      Log.w(TAG, "Error observing cloud reports", root)
      emit(CloudUiState.Error(root.message ?: "Failed to sync cloud reports"))
    }
    .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), CloudUiState.Loading)

  private var netScanJob: Job? = null
  private var portScanJob: Job? = null

  init {
    refreshNetworkSnapshot()
    viewModelScope.launch {
      PacketCaptureBus.packets.collect { pkt ->
        repo.recordCapturedPacket(pkt)
      }
    }
  }

  fun refreshNetworkSnapshot() {
    viewModelScope.launch {
      val snap = repo.getNetworkSnapshot()
      _uiState.update { state ->
        state.copy(
          networkSnapshot = snap,
          cidrInput = state.cidrInput.ifBlank { snap.defaultCidr },
          portTargetInput = state.portTargetInput.ifBlank { snap.activeIp },
        )
      }
    }
  }

  fun updateCidrInput(value: String) = _uiState.update { it.copy(cidrInput = value) }
  fun updatePortTargetInput(value: String) = _uiState.update { it.copy(portTargetInput = value) }
  fun updateCustomPortsInput(value: String) = _uiState.update { it.copy(customPortsInput = value) }
  fun updatePacketFilter(proto: String) = _uiState.update { it.copy(selectedPacketFilter = proto) }
  fun updatePacketSearch(query: String) = _uiState.update { it.copy(packetSearchQuery = query) }
  fun selectPacket(packet: CapturedPacketEntity?) = _uiState.update { it.copy(selectedPacket = packet) }
  fun updateMitmMode(mode: String) = _uiState.update { it.copy(mitmMode = mode) }
  fun updateMitmRule(rule: String) {
    repo.mitmLab.setRule(rule)
    _uiState.update { it.copy(mitmRule = rule) }
  }
  fun updateMitmMethod(method: String) = _uiState.update { it.copy(mitmMethod = method) }
  fun updateMitmPath(path: String) = _uiState.update { it.copy(mitmPath = path) }
  fun updateMitmBody(body: String) = _uiState.update { it.copy(mitmRequestBody = body) }
  fun updateWebUrlInput(url: String) = _uiState.update { it.copy(webUrlInput = url, webAuditError = null) }
  fun updateTerminalInput(cmd: String) = _uiState.update { it.copy(terminalInput = cmd) }
  fun dismissBanner() = _uiState.update { it.copy(statusBanner = null) }

  fun startNetworkScan(overrideCidr: String? = null) {
    netScanJob?.cancel()
    netScanJob = viewModelScope.launch {
      val snap = _uiState.value.networkSnapshot ?: repo.getNetworkSnapshot()
      val target = (overrideCidr ?: _uiState.value.cidrInput).trim().ifBlank { snap.defaultCidr }
      _uiState.update {
        it.copy(
          cidrInput = target,
          netScanProgress = ActiveScanProgress(isScanning = true, scanned = 0, total = 1, currentItem = target),
        )
      }
      val opId = repo.startCloudOperation("NETWORK_SCAN", target, "Subnet discovery started").getOrNull()
      val discovered = mutableListOf<DiscoveredHostEntity>()
      try {
        repo.scanNetworkStream(target, snap).collect { prog ->
          prog.discoveredHost?.let { host ->
            discovered += host
            repo.saveDiscoveredHosts(listOf(host))
          }
          _uiState.update {
            it.copy(
              netScanProgress = ActiveScanProgress(
                isScanning = true,
                scanned = prog.scannedCount,
                total = prog.totalCount,
                currentItem = prog.currentIp,
              )
            )
          }
        }
        val summary = "Discovered ${discovered.size} reachable host(s) in $target"
        repo.finishCloudOperation(opId, "COMPLETED", summary, discovered.size, if (discovered.isEmpty()) "INFO" else "LOW")
        _uiState.update {
          it.copy(
            netScanProgress = it.netScanProgress.copy(isScanning = false),
            statusBanner = summary,
          )
        }
      } catch (e: CancellationException) {
        repo.finishCloudOperation(opId, "FAILED", "Network scan cancelled", discovered.size, "INFO")
        _uiState.update { it.copy(netScanProgress = it.netScanProgress.copy(isScanning = false)) }
        throw e
      } catch (e: Exception) {
        val msg = e.message ?: "Network scan failed"
        repo.finishCloudOperation(opId, "FAILED", msg, discovered.size, "LOW")
        _uiState.update {
          it.copy(netScanProgress = ActiveScanProgress(isScanning = false, error = msg))
        }
      }
    }
  }

  fun stopNetworkScan() {
    netScanJob?.cancel()
    _uiState.update { it.copy(netScanProgress = it.netScanProgress.copy(isScanning = false)) }
  }

  fun clearHosts() = viewModelScope.launch { repo.clearHosts() }

  fun startPortScan(overrideHost: String? = null, overridePortsSpec: String? = null) {
    portScanJob?.cancel()
    portScanJob = viewModelScope.launch {
      val host = (overrideHost ?: _uiState.value.portTargetInput).trim()
      val spec = (overridePortsSpec ?: _uiState.value.customPortsInput).trim()
      val parsedPorts = try {
        repo.portScanner.parsePortSpecification(spec)
      } catch (e: Exception) {
        _uiState.update {
          it.copy(portScanProgress = ActiveScanProgress(isScanning = false, error = e.message ?: "Invalid ports"))
        }
        return@launch
      }

      _uiState.update {
        it.copy(
          portTargetInput = host,
          customPortsInput = spec,
          portScanProgress = ActiveScanProgress(isScanning = true, scanned = 0, total = parsedPorts.size, currentItem = host),
        )
      }

      val opId = repo.startCloudOperation("PORT_SCAN", host, "Scanning ${parsedPorts.size} TCP ports").getOrNull()
      val results = mutableListOf<PortResultEntity>()
      try {
        repo.scanPortsStream(host, parsedPorts).collect { prog ->
          results += prog.result
          _uiState.update {
            it.copy(
              portScanProgress = ActiveScanProgress(
                isScanning = true,
                scanned = prog.scannedCount,
                total = prog.totalCount,
                currentItem = "TCP/${prog.currentPort}",
              )
            )
          }
        }
        repo.savePortResults(host, results)
        val openCount = results.count { it.state == "OPEN" }
        val summary = "Scanned ${results.size} ports on $host: $openCount OPEN"
        repo.finishCloudOperation(
          opId, "COMPLETED", summary, openCount,
          if (openCount > 5) "MEDIUM" else if (openCount > 0) "LOW" else "INFO",
        )
        _uiState.update {
          it.copy(
            portScanProgress = it.portScanProgress.copy(isScanning = false),
            statusBanner = summary,
          )
        }
      } catch (e: CancellationException) {
        repo.finishCloudOperation(opId, "FAILED", "Port scan cancelled", results.count { it.state == "OPEN" }, "INFO")
        _uiState.update { it.copy(portScanProgress = it.portScanProgress.copy(isScanning = false)) }
        throw e
      } catch (e: Exception) {
        val msg = e.message ?: "Port scan failed"
        repo.finishCloudOperation(opId, "FAILED", msg, 0, "LOW")
        _uiState.update {
          it.copy(portScanProgress = ActiveScanProgress(isScanning = false, error = msg))
        }
      }
    }
  }

  fun selectPortPreset(preset: String) {
    val spec = when (preset) {
      "COMMON" -> PortScannerEngine.COMMON_PORTS.joinToString(",")
      "WEB" -> PortScannerEngine.WEB_PORTS.joinToString(",")
      "TOP100" -> "1-100"
      else -> _uiState.value.customPortsInput
    }
    _uiState.update { it.copy(customPortsInput = spec) }
  }

  fun stopPortScan() {
    portScanJob?.cancel()
    _uiState.update { it.copy(portScanProgress = it.portScanProgress.copy(isScanning = false)) }
  }

  fun clearPorts() = viewModelScope.launch { repo.clearPorts() }

  fun importPcapUri(uri: Uri) {
    viewModelScope.launch {
      val opId = repo.startCloudOperation("PACKET_CAPTURE", "pcap-import", "Parsing binary PCAP file").getOrNull()
      try {
        val count = repo.importPcapUri(uri)
        val summary = "Parsed and stored $count real IPv4 packet(s) from PCAP"
        repo.finishCloudOperation(opId, "COMPLETED", summary, count, "INFO")
        _uiState.update { it.copy(statusBanner = summary) }
      } catch (e: Exception) {
        val msg = e.message ?: "PCAP import failed"
        repo.finishCloudOperation(opId, "FAILED", msg, 0, "LOW")
        _uiState.update { it.copy(statusBanner = msg) }
      }
    }
  }

  fun clearPackets() = viewModelScope.launch { repo.clearPackets() }

  fun toggleMitmLab() {
    if (mitmStatus.value.isRunning) {
      repo.stopMitmLab()
      _uiState.update { it.copy(statusBanner = "Isolated MITM Lab stopped.") }
    } else {
      val st = repo.startMitmLab()
      _uiState.update {
        it.copy(statusBanner = "Isolated Lab listening on 127.0.0.1 (Proxy:${st.proxyPort} -> Target:${st.targetPort})")
      }
    }
  }

  fun executeMitmExchange() {
    viewModelScope.launch {
      val state = _uiState.value
      _uiState.update { it.copy(isMitmExecuting = true) }
      val opId = repo.startCloudOperation("MITM_LAB", "127.0.0.1", "Loopback ${state.mitmMode} (${state.mitmRule})").getOrNull()
      try {
        val ex = repo.executeMitmExchange(
          mode = state.mitmMode,
          method = state.mitmMethod,
          path = state.mitmPath,
          body = state.mitmRequestBody,
          rule = state.mitmRule,
        )
        val sev = if (ex.modified) "MEDIUM" else if (ex.tlsBlocked) "INFO" else "LOW"
        repo.finishCloudOperation(opId, "COMPLETED", ex.notes, 1, sev)
        _uiState.update { it.copy(isMitmExecuting = false, statusBanner = ex.notes) }
      } catch (e: Exception) {
        val msg = e.message ?: "MITM Lab exchange failed"
        repo.finishCloudOperation(opId, "FAILED", msg, 0, "LOW")
        _uiState.update { it.copy(isMitmExecuting = false, statusBanner = msg) }
      }
    }
  }

  fun clearMitmExchanges() = viewModelScope.launch { repo.clearMitmExchanges() }

  fun runWebAudit(overrideUrl: String? = null) {
    viewModelScope.launch {
      val target = (overrideUrl ?: _uiState.value.webUrlInput).trim()
      _uiState.update { it.copy(webUrlInput = target, isWebAuditing = true, webAuditError = null) }
      val opId = repo.startCloudOperation("WEB_AUDIT", target, "Running passive TLS & HTTP header audit").getOrNull()
      try {
        val audit = repo.runWebAudit(target)
        val sev = when {
          audit.riskScore >= 60 -> "HIGH"
          audit.riskScore >= 30 -> "MEDIUM"
          else -> "LOW"
        }
        val summary = "${audit.targetUrl} -> HTTP ${audit.httpStatus}, TLS ${audit.tlsVersion}, Risk ${audit.riskScore}/100"
        repo.finishCloudOperation(opId, "COMPLETED", summary, 1, sev)
        _uiState.update { it.copy(isWebAuditing = false, statusBanner = summary) }
      } catch (e: Exception) {
        val msg = e.message ?: "Web audit failed"
        repo.finishCloudOperation(opId, "FAILED", msg, 0, "LOW")
        _uiState.update { it.copy(isWebAuditing = false, webAuditError = msg) }
      }
    }
  }

  fun clearWebAudits() = viewModelScope.launch { repo.clearWebAudits() }

  fun analyzeApkUri(uri: Uri, displayName: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isApkAnalyzing = true, apkError = null) }
      val opId = repo.startCloudOperation("APK_ANALYSIS", displayName, "Static APK manifest & cert inspection").getOrNull()
      try {
        val report = repo.analyzeApkUri(uri, displayName)
        val sev = if (report.riskScore >= 50) "HIGH" else if (report.riskScore >= 25) "MEDIUM" else "LOW"
        val summary = "${report.packageName} v${report.versionName} | Risk ${report.riskScore}/100"
        repo.finishCloudOperation(opId, "COMPLETED", summary, report.permissionsCount, sev)
        _uiState.update { it.copy(isApkAnalyzing = false, statusBanner = summary) }
      } catch (e: Exception) {
        val msg = e.message ?: "APK analysis failed"
        repo.finishCloudOperation(opId, "FAILED", msg, 0, "LOW")
        _uiState.update { it.copy(isApkAnalyzing = false, apkError = msg) }
      }
    }
  }

  fun analyzeSelfApk() {
    viewModelScope.launch {
      _uiState.update { it.copy(isApkAnalyzing = true, apkError = null) }
      val opId = repo.startCloudOperation("APK_ANALYSIS", "self-package", "Self static APK inspection").getOrNull()
      try {
        val report = repo.analyzeSelfPackage()
        val summary = "${report.packageName} v${report.versionName} | Risk ${report.riskScore}/100"
        repo.finishCloudOperation(opId, "COMPLETED", summary, report.permissionsCount, "INFO")
        _uiState.update { it.copy(isApkAnalyzing = false, statusBanner = summary) }
      } catch (e: Exception) {
        val msg = e.message ?: "Self APK inspection failed"
        repo.finishCloudOperation(opId, "FAILED", msg, 0, "LOW")
        _uiState.update { it.copy(isApkAnalyzing = false, apkError = msg) }
      }
    }
  }

  fun clearApkReports() = viewModelScope.launch { repo.clearApkReports() }

  fun submitTerminalCommand(rawCommand: String? = null) {
    val cmd = (rawCommand ?: _uiState.value.terminalInput).trim()
    if (cmd.isEmpty()) return
    _uiState.update { it.copy(terminalInput = "", isTerminalBusy = true) }

    viewModelScope.launch {
      repo.appendTerminalLog("USER", cmd, "> $cmd")
      val snap = _uiState.value.networkSnapshot ?: repo.getNetworkSnapshot()
      val routed = repo.routeTerminalCommand(cmd, snap.defaultCidr)

      routed.fold(
        onSuccess = { (intent, note) ->
          repo.appendTerminalLog("AI", cmd, note)
          executeTerminalIntent(cmd, intent, snap)
        },
        onFailure = { err ->
          repo.appendTerminalLog(
            source = "SYSTEM",
            command = cmd,
            output = "AI router unavailable (${err.message}). Try structured commands: help, scan network, scan ports 127.0.0.1, capture test traffic, analyze packets, inspect dns example.com, check website security https://example.com, analyze apk, generate report",
            isError = true,
          )
        },
      )
      _uiState.update { it.copy(isTerminalBusy = false) }
    }
  }

  private suspend fun executeTerminalIntent(
    rawCmd: String,
    intent: TerminalCommandIntent,
    snap: DeviceNetworkSnapshot,
  ) {
    when (intent) {
      is TerminalCommandIntent.Help -> {
        repo.appendTerminalLog(
          "SYSTEM",
          rawCmd,
          """
          Available Commands:
          • scan network [cidr]        — Discover reachable LAN/loopback hosts
          • scan ports <host> [ports]  — TCP port scan & banner grab
          • capture test traffic       — Run loopback proxy exchange & capture wire frame
          • analyze packets            — Summarize captured packet protocols
          • inspect dns <domain>       — Resolve real A/AAAA DNS records
          • check website security <url> — Audit TLS cert & OWASP HTTP headers
          • analyze apk                — Static analysis of current APK metadata & SHA-256
          • mitm lab [rule]            — Run isolated 127.0.0.1 proxy exchange
          • generate report            — Save real findings summary to Firestore
          """.trimIndent(),
        )
      }
      is TerminalCommandIntent.ScanNetwork -> {
        val cidr = intent.cidr ?: snap.defaultCidr
        repo.appendTerminalLog("TOOL", rawCmd, "Executing NetworkScannerEngine on $cidr ...")
        val found = mutableListOf<DiscoveredHostEntity>()
        try {
          repo.scanNetworkStream(cidr, snap).collect { p ->
            p.discoveredHost?.let { found += it }
          }
          if (found.isNotEmpty()) repo.saveDiscoveredHosts(found)
          val text = if (found.isEmpty()) "0 hosts responded in $cidr." else found.joinToString("\n") {
            "• ${it.ipAddress} (${it.hostname}) ${it.latencyMs}ms ${if (it.isGateway) "[GW]" else ""}"
          }
          repo.appendTerminalLog("TOOL", rawCmd, "Confirmed ${found.size} host(s):\n$text")
        } catch (e: Exception) {
          repo.appendTerminalLog("TOOL", rawCmd, "Scan error: ${e.message}", isError = true)
        }
      }
      is TerminalCommandIntent.ScanPorts -> {
        val host = intent.host
        val portList = try {
          if (intent.portsSpec.isNullOrBlank()) PortScannerEngine.COMMON_PORTS
          else repo.portScanner.parsePortSpecification(intent.portsSpec)
        } catch (e: Exception) {
          repo.appendTerminalLog("TOOL", rawCmd, "Invalid port spec: ${e.message}", isError = true)
          return
        }
        repo.appendTerminalLog("TOOL", rawCmd, "Probing ${portList.size} TCP ports on $host ...")
        val results = mutableListOf<PortResultEntity>()
        try {
          repo.scanPortsStream(host, portList).collect { results += it.result }
          repo.savePortResults(host, results)
          val open = results.filter { it.state == "OPEN" }
          val text = if (open.isEmpty()) "0 OPEN ports out of ${results.size} probed on $host." else open.joinToString("\n") {
            "• TCP/${it.port} (${it.serviceName}) OPEN [${it.latencyMs}ms] ${it.banner}"
          }
          repo.appendTerminalLog("TOOL", rawCmd, text)
        } catch (e: Exception) {
          repo.appendTerminalLog("TOOL", rawCmd, "Port scan error: ${e.message}", isError = true)
        }
      }
      is TerminalCommandIntent.CaptureTestTraffic, is TerminalCommandIntent.MitmExchange -> {
        val rule = (intent as? TerminalCommandIntent.MitmExchange)?.rule ?: "INJECT_HEADER"
        repo.startMitmLab()
        val ex = repo.executeMitmExchange("PLAINTEXT_HTTP", "POST", "/api/session", """{"source":"terminal"}""", rule)
        repo.appendTerminalLog(
          "TOOL",
          rawCmd,
          "Loopback proxy exchange confirmed: HTTP ${ex.responseCode} in ${ex.latencyMs}ms | Modified=${ex.modified}\n${ex.responseBody}",
        )
      }
      is TerminalCommandIntent.AnalyzePackets -> {
        val pkts = packets.value
        val byProto = pkts.groupingBy { it.protocol }.eachCount()
        repo.appendTerminalLog(
          "TOOL",
          rawCmd,
          "Captured packets in DB: ${pkts.size}\nBreakdown: ${if (byProto.isEmpty()) "None yet (start VpnService, import .pcap, or run MITM Lab)" else byProto.entries.joinToString { "${it.key}=${it.value}" }}",
        )
      }
      is TerminalCommandIntent.InspectDns -> {
        try {
          val out = repo.inspectDnsDomain(intent.domain)
          repo.appendTerminalLog("TOOL", rawCmd, out)
        } catch (e: Exception) {
          repo.appendTerminalLog("TOOL", rawCmd, "DNS lookup failed: ${e.message}", isError = true)
        }
      }
      is TerminalCommandIntent.CheckWebsite -> {
        try {
          val audit = repo.runWebAudit(intent.url)
          repo.appendTerminalLog(
            "TOOL",
            rawCmd,
            "Audit confirmed for ${audit.targetUrl} (${audit.resolvedIps}):\nHTTP ${audit.httpStatus} | TLS ${audit.tlsVersion} | Risk ${audit.riskScore}/100\n${audit.findingsSummary}",
          )
        } catch (e: Exception) {
          repo.appendTerminalLog("TOOL", rawCmd, "Web audit failed: ${e.message}", isError = true)
        }
      }
      is TerminalCommandIntent.AnalyzeApk -> {
        try {
          val report = repo.analyzeSelfPackage()
          repo.appendTerminalLog(
            "TOOL",
            rawCmd,
            "Static APK analysis confirmed:\nPackage: ${report.packageName} v${report.versionName}\nSHA-256: ${report.sha256Hash}\nPermissions: ${report.permissionsCount} | Risk: ${report.riskScore}/100",
          )
        } catch (e: Exception) {
          repo.appendTerminalLog("TOOL", rawCmd, "APK analysis failed: ${e.message}", isError = true)
        }
      }
      is TerminalCommandIntent.GenerateReport -> {
        val summary = buildConsolidatedSummary()
        val res = repo.saveCloudReport(
          title = "Vanta Security Assessment",
          toolType = "AI_TERMINAL",
          target = snap.defaultCidr,
          riskScore = computeOverallRisk(),
          content = summary,
        )
        res.fold(
          onSuccess = { id -> repo.appendTerminalLog("TOOL", rawCmd, "Saved report $id to Firestore:\n$summary") },
          onFailure = { err -> repo.appendTerminalLog("TOOL", rawCmd, "Report save failed: ${err.message}", isError = true) },
        )
      }
      is TerminalCommandIntent.AiResponseOnly -> {
        repo.appendTerminalLog("AI", rawCmd, intent.explanation)
      }
    }
  }

  fun analyzeLatestResultsWithAi(moduleTitle: String, rawData: String) {
    viewModelScope.launch {
      _uiState.update { it.copy(isAiAnalyzing = true, aiAnalysisError = null) }
      val result = repo.askAiAnalysis(moduleTitle, rawData)
      result.fold(
        onSuccess = { text ->
          _uiState.update { it.copy(isAiAnalyzing = false, aiAnalysisResult = text) }
        },
        onFailure = { err ->
          _uiState.update { it.copy(isAiAnalyzing = false, aiAnalysisError = err.message ?: "AI analysis failed") }
        },
      )
    }
  }

  fun saveCurrentReportToCloud(title: String = "Vanta Toolkit Report") {
    viewModelScope.launch {
      val content = buildConsolidatedSummary()
      val target = _uiState.value.networkSnapshot?.defaultCidr ?: "local"
      val res = repo.saveCloudReport(title, "CONSOLIDATED", target, computeOverallRisk(), content)
      res.fold(
        onSuccess = { _uiState.update { it.copy(statusBanner = "تم حفظ التقرير في Firestore بنجاح") } },
        onFailure = { err -> _uiState.update { it.copy(statusBanner = "فشل حفظ التقرير: ${err.message}") } },
      )
    }
  }

  fun deleteCloudOperation(id: String) = viewModelScope.launch { repo.deleteCloudOperation(id) }
  fun deleteCloudReport(id: String) = viewModelScope.launch { repo.deleteCloudReport(id) }
  fun clearTerminalLogs() = viewModelScope.launch { repo.clearTerminalLogs() }

  fun buildExportJsonString(): String = repo.buildExportJson(
    hosts = hosts.value,
    ports = ports.value,
    packets = packets.value,
    mitm = mitmExchanges.value,
    webAudits = webAudits.value,
    apkReports = apkReports.value,
  )

  fun buildConsolidatedSummary(): String {
    val openPorts = ports.value.filter { it.state == "OPEN" }
    val latestWeb = webAudits.value.firstOrNull()
    val latestApk = apkReports.value.firstOrNull()
    return buildString {
      appendLine("VANTA HACKER X — Factual Execution Summary")
      appendLine("Discovered Hosts: ${hosts.value.size}")
      appendLine("Open TCP Ports: ${openPorts.size} (${openPorts.take(10).joinToString { "${it.targetHost}:${it.port}" }})")
      appendLine("Captured Packets: ${packets.value.size}")
      appendLine("MITM Lab Exchanges: ${mitmExchanges.value.size}")
      if (latestWeb != null) {
        appendLine("Latest Web Audit: ${latestWeb.targetUrl} (HTTP ${latestWeb.httpStatus}, Risk ${latestWeb.riskScore}/100)")
      }
      if (latestApk != null) {
        appendLine("Latest APK Analysis: ${latestApk.packageName} (Risk ${latestApk.riskScore}/100)")
      }
    }.trim()
  }

  private fun computeOverallRisk(): Int {
    val webMax = webAudits.value.maxOfOrNull { it.riskScore } ?: 0
    val apkMax = apkReports.value.maxOfOrNull { it.riskScore } ?: 0
    val openPortsCount = ports.value.count { it.state == "OPEN" }
    return maxOf(webMax, apkMax, (openPortsCount * 5).coerceAtMost(50)).coerceIn(0, 100)
  }

  override fun onCleared() {
    super.onCleared()
    repo.stopMitmLab()
  }
}
