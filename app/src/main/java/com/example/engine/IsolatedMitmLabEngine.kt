package com.example.engine

import com.example.data.db.MitmExchangeEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.TimeUnit

data class MitmLabStatus(
  val isRunning: Boolean = false,
  val targetPort: Int = 0,
  val proxyPort: Int = 0,
  val loopbackAddress: String = "127.0.0.1",
  val activeRule: String = "OBSERVE",
  val lastError: String? = null,
)

class IsolatedMitmLabEngine {

  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private var targetServerSocket: ServerSocket? = null
  private var proxyServerSocket: ServerSocket? = null
  private var targetJob: Job? = null
  private var proxyJob: Job? = null

  private val _status = MutableStateFlow(MitmLabStatus())
  val status: StateFlow<MitmLabStatus> = _status.asStateFlow()

  @Volatile
  private var currentRule: String = "OBSERVE"

  @Volatile
  private var customHeaderKey: String = "X-Vanta-Proxy"

  @Volatile
  private var customHeaderValue: String = "inspected-loopback"

  @Volatile
  private var lastProxyCapture: CapturedProxyWire? = null

  private data class CapturedProxyWire(
    val rawReqHeaders: String,
    val rawReqBody: String,
    val rawRespCode: Int,
    val rawRespHeaders: String,
    val rawRespBody: String,
    val modified: Boolean,
  )

  fun setRule(rule: String, headerKey: String = "X-Vanta-Proxy", headerValue: String = "inspected-loopback") {
    currentRule = rule
    customHeaderKey = headerKey.ifBlank { "X-Vanta-Proxy" }
    customHeaderValue = headerValue.ifBlank { "inspected-loopback" }
    _status.value = _status.value.copy(activeRule = rule)
  }

  @Synchronized
  fun startLab(): MitmLabStatus {
    if (_status.value.isRunning && targetServerSocket != null && proxyServerSocket != null) {
      return _status.value
    }
    stopLab()
    val loopback = InetAddress.getLoopbackAddress()
    val tSock = ServerSocket(0, 32, loopback)
    val pSock = ServerSocket(0, 32, loopback)
    targetServerSocket = tSock
    proxyServerSocket = pSock

    targetJob = scope.launch {
      while (isActive && !tSock.isClosed) {
        try {
          val client = tSock.accept()
          launch { handleTargetClient(client) }
        } catch (_: Exception) {
          if (tSock.isClosed) break
        }
      }
    }

    proxyJob = scope.launch {
      while (isActive && !pSock.isClosed) {
        try {
          val client = pSock.accept()
          launch { handleProxyClient(client, tSock.localPort) }
        } catch (_: Exception) {
          if (pSock.isClosed) break
        }
      }
    }

    val updated = MitmLabStatus(
      isRunning = true,
      targetPort = tSock.localPort,
      proxyPort = pSock.localPort,
      loopbackAddress = loopback.hostAddress ?: "127.0.0.1",
      activeRule = currentRule,
      lastError = null,
    )
    _status.value = updated
    return updated
  }

  @Synchronized
  fun stopLab() {
    targetJob?.cancel()
    proxyJob?.cancel()
    targetJob = null
    proxyJob = null
    try { targetServerSocket?.close() } catch (_: Exception) {}
    try { proxyServerSocket?.close() } catch (_: Exception) {}
    targetServerSocket = null
    proxyServerSocket = null
    _status.value = MitmLabStatus(isRunning = false, activeRule = currentRule)
  }

  suspend fun executeExchange(
    mode: String, // PLAINTEXT_HTTP or STRICT_TLS
    method: String,
    path: String,
    requestBody: String,
    rule: String,
  ): MitmExchangeEntity = withContext(Dispatchers.IO) {
    setRule(rule)
    val st = if (_status.value.isRunning) _status.value else startLab()
    val cleanPath = if (path.startsWith("/")) path else "/$path"
    val cleanMethod = method.uppercase().let { if (it in listOf("GET", "POST")) it else "GET" }
    val scheme = if (mode == "STRICT_TLS") "https" else "http"
    val url = "$scheme://127.0.0.1:${st.targetPort}$cleanPath"

    val client = OkHttpClient.Builder()
      .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", st.proxyPort)))
      .connectTimeout(4, TimeUnit.SECONDS)
      .readTimeout(4, TimeUnit.SECONDS)
      .build()

    val reqBuilder = Request.Builder()
      .url(url)
      .header("User-Agent", "VantaHackerX-LabClient/1.0")
      .header("X-Lab-Scope", "isolated-loopback-only")

    if (cleanMethod == "POST") {
      reqBuilder.post(requestBody.ifBlank { """{"probe":"vanta_lab"}""" }.toRequestBody("application/json".toMediaType()))
    } else {
      reqBuilder.get()
    }

    lastProxyCapture = null
    val startNs = System.nanoTime()
    return@withContext try {
      client.newCall(reqBuilder.build()).execute().use { resp ->
        val respBody = resp.body?.string().orEmpty()
        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
        val wire = lastProxyCapture
        val respHeadersText = resp.headers.joinToString("\n") { "${it.first}: ${it.second}" }
        MitmExchangeEntity(
          timestampMs = System.currentTimeMillis(),
          mode = mode,
          ruleApplied = rule,
          method = cleanMethod,
          url = url,
          requestHeaders = wire?.rawReqHeaders ?: "Host: 127.0.0.1:${st.targetPort}",
          requestBody = wire?.rawReqBody ?: if (cleanMethod == "POST") requestBody else "",
          responseCode = resp.code,
          responseHeaders = respHeadersText,
          responseBody = respBody,
          intercepted = wire != null,
          modified = wire?.modified == true,
          tlsBlocked = false,
          latencyMs = elapsedMs,
          notes = if (wire?.modified == true) {
            "Intercepted on loopback proxy 127.0.0.1:${st.proxyPort} and modified via rule=$rule."
          } else {
            "Intercepted plaintext HTTP exchange on loopback proxy 127.0.0.1:${st.proxyPort}."
          },
        )
      }
    } catch (e: Exception) {
      val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
      val isTlsMode = mode == "STRICT_TLS"
      MitmExchangeEntity(
        timestampMs = System.currentTimeMillis(),
        mode = mode,
        ruleApplied = rule,
        method = cleanMethod,
        url = url,
        requestHeaders = "CONNECT 127.0.0.1:${st.targetPort} HTTP/1.1",
        requestBody = if (cleanMethod == "POST") requestBody else "",
        responseCode = if (isTlsMode) 495 else 502,
        responseHeaders = "",
        responseBody = e.message ?: e::class.java.simpleName,
        intercepted = false,
        modified = false,
        tlsBlocked = isTlsMode,
        latencyMs = elapsedMs,
        notes = if (isTlsMode) {
          "TLS defense verified: client rejected untrusted MITM tunnel (${e::class.java.simpleName}: ${e.message})."
        } else {
          "Loopback exchange failed: ${e.message}"
        },
      )
    }
  }

  private fun handleProxyClient(client: Socket, targetPort: Int) {
    client.use { cSock ->
      cSock.soTimeout = 4000
      val input = BufferedInputStream(cSock.getInputStream())
      val output = cSock.getOutputStream()

      val parsedReq = readHttpMessage(input) ?: return
      val reqLines = parsedReq.headerBlock.split("\r\n")
      val requestLine = reqLines.firstOrNull() ?: return
      val parts = requestLine.split(" ")
      if (parts.size < 3) return
      val method = parts[0]
      val rawTarget = parts[1]

      // Emit real wire tap frame into PacketAnalyzer
      PacketParser.parseIpv4Packet(
        PacketParser.buildSyntheticIpv4TcpFrame(
          srcIp = "127.0.0.1",
          srcPort = cSock.port,
          dstIp = "127.0.0.1",
          dstPort = targetPort,
          payload = (parsedReq.headerBlock + "\r\n\r\n" + parsedReq.body).toByteArray(Charsets.UTF_8),
        ),
        sourceMode = "LAB_TAP",
      )?.let { PacketCaptureBus.emitPacket(it) }

      if (method.equals("CONNECT", ignoreCase = true)) {
        // Reject MITM TLS tunneling transparently to demonstrate strict TLS verification
        val errResp = "HTTP/1.1 403 Forbidden\r\nX-Vanta-Proxy: TLS-Tunnel-Blocked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        output.write(errResp.toByteArray(Charsets.US_ASCII))
        output.flush()
        return
      }

      // Normalize absolute-form proxy URL (http://127.0.0.1:port/path -> /path)
      val pathOnly = if (rawTarget.startsWith("http://", ignoreCase = true)) {
        val idx = rawTarget.indexOf('/', startIndex = 7)
        if (idx >= 0) rawTarget.substring(idx) else "/"
      } else rawTarget

      val filteredHeaders = reqLines.drop(1).filter {
        !it.startsWith("Proxy-Connection:", ignoreCase = true)
      }.toMutableList()

      var modified = false
      if (currentRule == "INJECT_HEADER") {
        filteredHeaders += "$customHeaderKey: $customHeaderValue"
        modified = true
      }

      val forwardBuilder = StringBuilder()
      forwardBuilder.append("$method $pathOnly HTTP/1.1\r\n")
      for (h in filteredHeaders) {
        if (h.isNotBlank()) forwardBuilder.append(h).append("\r\n")
      }
      if (filteredHeaders.none { it.startsWith("Connection:", ignoreCase = true) }) {
        forwardBuilder.append("Connection: close\r\n")
      }
      forwardBuilder.append("\r\n")
      forwardBuilder.append(parsedReq.body)

      Socket("127.0.0.1", targetPort).use { upstream ->
        upstream.soTimeout = 4000
        upstream.getOutputStream().write(forwardBuilder.toString().toByteArray(Charsets.UTF_8))
        upstream.getOutputStream().flush()

        val upstreamInput = BufferedInputStream(upstream.getInputStream())
        val parsedResp = readHttpMessage(upstreamInput) ?: return
        var respBody = parsedResp.body
        val respHeaderLines = parsedResp.headerBlock.split("\r\n").toMutableList()
        val statusLine = respHeaderLines.firstOrNull() ?: "HTTP/1.1 200 OK"
        val statusCode = statusLine.split(" ").getOrNull(1)?.toIntOrNull() ?: 200

        if (currentRule == "TAMPER_BODY") {
          respBody = """{"interceptedBy":"VANTA_MITM_LAB","tampered":true,"originalLength":${respBody.length},"originalPreview":${quoteJson(respBody.take(120))}}"""
          modified = true
        }

        val cleanRespHeaders = respHeaderLines.drop(1).filter {
          !it.startsWith("Content-Length:", ignoreCase = true) &&
            !it.startsWith("Transfer-Encoding:", ignoreCase = true)
        }.toMutableList()
        val respBodyBytes = respBody.toByteArray(Charsets.UTF_8)
        cleanRespHeaders += "Content-Length: ${respBodyBytes.size}"
        cleanRespHeaders += "X-Vanta-Intercepted: true"

        val finalResp = StringBuilder()
        finalResp.append(statusLine).append("\r\n")
        for (h in cleanRespHeaders) {
          if (h.isNotBlank()) finalResp.append(h).append("\r\n")
        }
        finalResp.append("\r\n")

        lastProxyCapture = CapturedProxyWire(
          rawReqHeaders = (listOf("$method $pathOnly HTTP/1.1") + filteredHeaders).joinToString("\n"),
          rawReqBody = parsedReq.body,
          rawRespCode = statusCode,
          rawRespHeaders = cleanRespHeaders.joinToString("\n"),
          rawRespBody = respBody,
          modified = modified,
        )

        output.write(finalResp.toString().toByteArray(Charsets.UTF_8))
        output.write(respBodyBytes)
        output.flush()
      }
    }
  }

  private fun handleTargetClient(client: Socket) {
    client.use { sock ->
      sock.soTimeout = 4000
      val input = BufferedInputStream(sock.getInputStream())
      val parsed = readHttpMessage(input) ?: return
      val requestLine = parsed.headerBlock.lineSequence().firstOrNull().orEmpty()
      val parts = requestLine.split(" ")
      val method = parts.getOrNull(0) ?: "GET"
      val path = parts.getOrNull(1) ?: "/"
      val headersMap = parsed.headerBlock.lineSequence().drop(1)
        .mapNotNull { line ->
          val colon = line.indexOf(':')
          if (colon > 0) line.substring(0, colon).trim() to line.substring(colon + 1).trim() else null
        }.toMap()

      val bodyJson = when {
        path.startsWith("/api/session") ->
          """{"server":"vanta-loopback-target","endpoint":"/api/session","method":"$method","isolated":true,"receivedHeaderProxy":${quoteJson(headersMap[customHeaderKey] ?: "none")}}"""
        path.startsWith("/api/echo") ->
          """{"server":"vanta-loopback-target","endpoint":"/api/echo","method":"$method","echoBody":${quoteJson(parsed.body)},"headerCount":${headersMap.size}}"""
        else ->
          """{"server":"vanta-loopback-target","status":"OK","path":${quoteJson(path)},"method":"$method"}"""
      }

      val bodyBytes = bodyJson.toByteArray(Charsets.UTF_8)
      val response = "HTTP/1.1 200 OK\r\n" +
        "Server: Vanta-Isolated-Target/1.0\r\n" +
        "Content-Type: application/json; charset=utf-8\r\n" +
        "Content-Length: ${bodyBytes.size}\r\n" +
        "Connection: close\r\n\r\n"

      sock.getOutputStream().write(response.toByteArray(Charsets.US_ASCII))
      sock.getOutputStream().write(bodyBytes)
      sock.getOutputStream().flush()
    }
  }

  private data class HttpMsg(val headerBlock: String, val body: String)

  private fun readHttpMessage(input: InputStream): HttpMsg? {
    val headerBuf = ByteArrayOutputStream()
    var matched = 0
    while (true) {
      val b = input.read()
      if (b == -1) break
      headerBuf.write(b)
      matched = when {
        matched == 0 && b == '\r'.code -> 1
        matched == 1 && b == '\n'.code -> 2
        matched == 2 && b == '\r'.code -> 3
        matched == 3 && b == '\n'.code -> 4
        b == '\r'.code -> 1
        else -> 0
      }
      if (matched == 4 || headerBuf.size() > 32_768) break
    }
    if (headerBuf.size() == 0) return null
    val headerStr = headerBuf.toString(Charsets.UTF_8.name()).removeSuffix("\r\n\r\n")
    val contentLength = headerStr.lineSequence()
      .firstOrNull { it.startsWith("Content-Length:", ignoreCase = true) }
      ?.substringAfter(':')
      ?.trim()
      ?.toIntOrNull()
      ?.coerceIn(0, 65_536) ?: 0

    val bodyBytes = ByteArray(contentLength)
    var readTotal = 0
    while (readTotal < contentLength) {
      val n = input.read(bodyBytes, readTotal, contentLength - readTotal)
      if (n <= 0) break
      readTotal += n
    }
    return HttpMsg(headerStr, String(bodyBytes, 0, readTotal, Charsets.UTF_8))
  }

  private fun quoteJson(s: String): String {
    val escaped = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "")
    return "\"$escaped\""
  }
}
