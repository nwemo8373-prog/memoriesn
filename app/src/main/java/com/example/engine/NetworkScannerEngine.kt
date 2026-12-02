package com.example.engine

import com.example.data.db.DiscoveredHostEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

data class NetworkScanProgress(
  val scannedCount: Int,
  val totalCount: Int,
  val currentIp: String,
  val discoveredHost: DiscoveredHostEntity? = null,
)

class NetworkScannerEngine(
  private val probePorts: List<Int> = listOf(80, 443, 22, 53, 8080),
) {

  fun expandCidrTargets(cidrOrIp: String, maxHosts: Int = 254): List<String> {
    val trimmed = cidrOrIp.trim()
    require(trimmed.isNotBlank()) { "Target CIDR or IP cannot be empty." }

    if (!trimmed.contains('/')) {
      val resolved = InetAddress.getByName(trimmed)
      return listOf(resolved.hostAddress ?: trimmed)
    }

    val parts = trimmed.split('/')
    require(parts.size == 2) { "Invalid CIDR format: $trimmed" }
    val baseIp = parts[0].trim()
    val prefix = parts[1].trim().toIntOrNull()
      ?: throw IllegalArgumentException("Invalid CIDR prefix in: $trimmed")
    require(prefix in 16..32) { "CIDR prefix must be between /16 and /32 for safe scanning." }

    val bytes = InetAddress.getByName(baseIp).address
    require(bytes.size == 4) { "Only IPv4 CIDR ranges are supported." }

    val ipInt = ((bytes[0].toInt() and 0xFF) shl 24) or
      ((bytes[1].toInt() and 0xFF) shl 16) or
      ((bytes[2].toInt() and 0xFF) shl 8) or
      (bytes[3].toInt() and 0xFF)

    if (prefix == 32) return listOf(baseIp)

    val mask = -1 shl (32 - prefix)
    val network = ipInt and mask
    val broadcast = network or mask.inv()
    val firstHost = if (prefix <= 30) network + 1 else network
    val lastHost = if (prefix <= 30) broadcast - 1 else broadcast

    val targets = mutableListOf<String>()
    var cur = firstHost
    while (cur <= lastHost && targets.size < maxHosts) {
      targets += intToIpv4(cur)
      cur++
    }
    return targets
  }

  fun scanCidrStream(
    cidrOrIp: String,
    gatewayIp: String = "N/A",
    arpTable: Map<String, String> = emptyMap(),
    localIp: String = "",
    timeoutMs: Int = 350,
    concurrency: Int = 24,
  ): Flow<NetworkScanProgress> = flow {
    val targets = expandCidrTargets(cidrOrIp)
    val semaphore = Semaphore(concurrency.coerceIn(1, 48))
    var completed = 0

    // Process in chunks so UI receives smooth real-time progress without buffering all 254 at once
    val chunkSize = concurrency.coerceIn(4, 32)
    for (chunk in targets.chunked(chunkSize)) {
      val results = coroutineScope {
        chunk.map { ip ->
          async(Dispatchers.IO) {
            semaphore.withPermit {
              probeHost(
                ip = ip,
                gatewayIp = gatewayIp,
                arpTable = arpTable,
                localIp = localIp,
                timeoutMs = timeoutMs,
              )
            }
          }
        }.awaitAll()
      }

      for ((idx, host) in results.withIndex()) {
        completed++
        emit(
          NetworkScanProgress(
            scannedCount = completed,
            totalCount = targets.size,
            currentIp = chunk[idx],
            discoveredHost = host,
          )
        )
      }
    }
  }.flowOn(Dispatchers.IO)

  internal fun probeHost(
    ip: String,
    gatewayIp: String,
    arpTable: Map<String, String>,
    localIp: String,
    timeoutMs: Int,
  ): DiscoveredHostEntity? {
    val startNs = System.nanoTime()
    val address = try {
      InetAddress.getByName(ip)
    } catch (_: Exception) {
      return null
    }

    val openHints = mutableListOf<Int>()
    var reachable = try {
      address.isReachable(timeoutMs)
    } catch (_: Exception) {
      false
    }

    if (!reachable || ip == gatewayIp || ip == localIp) {
      for (port in probePorts) {
        if (tryTcpConnect(ip, port, (timeoutMs / 2).coerceAtLeast(120))) {
          reachable = true
          openHints += port
        }
      }
    }

    if (!reachable && ip != localIp) return null

    val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
    val hostName = try {
      val canonical = address.canonicalHostName
      if (canonical == ip && ip == localIp) "this-device.local" else canonical
    } catch (_: Exception) {
      ip
    }

    val mac = arpTable[ip] ?: if (ip == localIp) "LOCAL_DEVICE" else "OS_RESTRICTED"

    return DiscoveredHostEntity(
      ipAddress = ip,
      hostname = hostName,
      macAddress = mac,
      interfaceName = if (ip == localIp) "self" else "lan",
      latencyMs = elapsedMs,
      isGateway = ip == gatewayIp,
      isReachable = true,
      openHintPorts = openHints.joinToString(","),
    )
  }

  private fun tryTcpConnect(ip: String, port: Int, timeoutMs: Int): Boolean {
    return try {
      Socket().use { socket ->
        socket.connect(InetSocketAddress(ip, port), timeoutMs)
        true
      }
    } catch (_: Exception) {
      false
    }
  }

  private fun intToIpv4(value: Int): String =
    "${(value ushr 24) and 0xFF}.${(value ushr 16) and 0xFF}.${(value ushr 8) and 0xFF}.${value and 0xFF}"
}
