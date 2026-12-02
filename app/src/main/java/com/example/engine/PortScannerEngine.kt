package com.example.engine

import com.example.data.db.PortResultEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

data class PortScanProgress(
  val scannedCount: Int,
  val totalCount: Int,
  val currentPort: Int,
  val result: PortResultEntity,
)

class PortScannerEngine {

  companion object {
    val COMMON_PORTS = listOf(
      21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
      993, 995, 1433, 3306, 3389, 5432, 6379, 8000, 8080, 8443,
    )

    val WEB_PORTS = listOf(80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9000)

    private val SERVICE_NAMES = mapOf(
      21 to "FTP",
      22 to "SSH",
      23 to "Telnet",
      25 to "SMTP",
      53 to "DNS",
      80 to "HTTP",
      110 to "POP3",
      143 to "IMAP",
      443 to "HTTPS",
      445 to "SMB",
      993 to "IMAPS",
      995 to "POP3S",
      1433 to "MSSQL",
      3000 to "Dev-HTTP",
      3306 to "MySQL",
      3389 to "RDP",
      5000 to "HTTP-Alt",
      5432 to "PostgreSQL",
      6379 to "Redis",
      8000 to "HTTP-Alt",
      8080 to "HTTP-Proxy",
      8443 to "HTTPS-Alt",
      8888 to "HTTP-Alt",
      9000 to "Service",
    )

    fun serviceForPort(port: Int): String = SERVICE_NAMES[port] ?: "TCP/$port"
  }

  fun parsePortSpecification(spec: String, maxPorts: Int = 1024): List<Int> {
    val clean = spec.trim()
    require(clean.isNotBlank()) { "Port specification cannot be empty." }
    val ports = linkedSetOf<Int>()
    for (token in clean.split(',')) {
      val part = token.trim()
      if (part.isEmpty()) continue
      if (part.contains('-')) {
        val bounds = part.split('-')
        require(bounds.size == 2) { "Invalid port range: $part" }
        val start = bounds[0].trim().toIntOrNull()
          ?: throw IllegalArgumentException("Invalid start port: ${bounds[0]}")
        val end = bounds[1].trim().toIntOrNull()
          ?: throw IllegalArgumentException("Invalid end port: ${bounds[1]}")
        require(start in 1..65535 && end in 1..65535 && start <= end) {
          "Port range out of bounds: $part"
        }
        for (p in start..end) {
          ports += p
          if (ports.size >= maxPorts) break
        }
      } else {
        val port = part.toIntOrNull()
          ?: throw IllegalArgumentException("Invalid port number: $part")
        require(port in 1..65535) { "Port out of bounds (1..65535): $port" }
        ports += port
      }
      if (ports.size >= maxPorts) break
    }
    require(ports.isNotEmpty()) { "No valid ports parsed from specification." }
    return ports.toList()
  }

  fun scanPortsStream(
    targetHost: String,
    ports: List<Int>,
    timeoutMs: Int = 500,
    concurrency: Int = 20,
  ): Flow<PortScanProgress> = flow {
    val cleanHost = targetHost.trim()
    require(cleanHost.isNotBlank()) { "Target host cannot be empty." }
    val resolvedIp = InetAddress.getByName(cleanHost).hostAddress ?: cleanHost
    val semaphore = Semaphore(concurrency.coerceIn(1, 40))
    var completed = 0

    for (chunk in ports.chunked(concurrency.coerceIn(4, 24))) {
      val results = coroutineScope {
        chunk.map { port ->
          async(Dispatchers.IO) {
            semaphore.withPermit {
              probePort(cleanHost, resolvedIp, port, timeoutMs)
            }
          }
        }.awaitAll()
      }

      for (res in results) {
        completed++
        emit(
          PortScanProgress(
            scannedCount = completed,
            totalCount = ports.size,
            currentPort = res.port,
            result = res,
          )
        )
      }
    }
  }.flowOn(Dispatchers.IO)

  internal fun probePort(
    displayHost: String,
    resolvedIp: String,
    port: Int,
    timeoutMs: Int,
  ): PortResultEntity {
    val startNs = System.nanoTime()
    var state = "CLOSED"
    var banner = ""

    try {
      Socket().use { socket ->
        socket.connect(InetSocketAddress(resolvedIp, port), timeoutMs)
        state = "OPEN"
        banner = grabBanner(socket, port)
      }
    } catch (_: SocketTimeoutException) {
      state = "TIMEOUT"
    } catch (_: ConnectException) {
      state = "CLOSED"
    } catch (e: Exception) {
      state = "CLOSED"
      banner = e.message?.take(120).orEmpty()
    }

    val latencyMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
    return PortResultEntity(
      targetHost = displayHost,
      port = port,
      protocol = "TCP",
      state = state,
      serviceName = serviceForPort(port),
      banner = banner,
      latencyMs = latencyMs,
    )
  }

  private fun grabBanner(socket: Socket, port: Int): String {
    return try {
      socket.soTimeout = 350
      val input = socket.getInputStream()
      // Wait briefly for server-first banners (SSH, FTP, SMTP)
      if (input.available() == 0 && port in listOf(80, 8000, 8080, 8888, 3000, 5000, 9000)) {
        val out = socket.getOutputStream()
        out.write("HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n".toByteArray(Charsets.US_ASCII))
        out.flush()
      }
      val reader = BufferedReader(InputStreamReader(input, Charsets.UTF_8))
      val line = reader.readLine()?.trim().orEmpty()
      line.take(180)
    } catch (_: Exception) {
      ""
    }
  }
}
