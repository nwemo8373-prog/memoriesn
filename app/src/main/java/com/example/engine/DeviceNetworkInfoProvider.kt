package com.example.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

data class LocalInterfaceInfo(
  val name: String,
  val ipAddress: String,
  val prefixLength: Int,
  val cidr: String,
  val macAddress: String,
  val isLoopback: Boolean,
)

data class DeviceNetworkSnapshot(
  val transportLabel: String,
  val isConnected: Boolean,
  val activeIp: String,
  val defaultCidr: String,
  val gatewayIp: String,
  val dnsServers: List<String>,
  val interfaces: List<LocalInterfaceInfo>,
  val arpEntries: Map<String, String>,
  val osLimitationsNote: String,
)

object DeviceNetworkInfoProvider {

  fun captureSnapshot(context: Context): DeviceNetworkSnapshot {
    val interfaces = mutableListOf<LocalInterfaceInfo>()
    try {
      val netIfaces = NetworkInterface.getNetworkInterfaces()
      while (netIfaces != null && netIfaces.hasMoreElements()) {
        val iface = netIfaces.nextElement()
        if (!iface.isUp) continue
        val hwBytes = try {
          iface.hardwareAddress
        } catch (_: SecurityException) {
          null
        }
        val mac = hwBytes?.joinToString(":") { "%02X".format(it) } ?: "RESTRICTED_BY_OS"
        for (addr in iface.interfaceAddresses) {
          val inet = addr.address
          if (inet is Inet4Address) {
            val ip = inet.hostAddress ?: continue
            val prefix = addr.networkPrefixLength.toInt().coerceIn(8, 32)
            val cidr = computeNetworkCidr(ip, prefix)
            interfaces += LocalInterfaceInfo(
              name = iface.name,
              ipAddress = ip,
              prefixLength = prefix,
              cidr = cidr,
              macAddress = mac,
              isLoopback = iface.isLoopback,
            )
          }
        }
      }
    } catch (_: Exception) {
      // Fallback gracefully if interface enumeration fails
    }

    var transportLabel = "OFFLINE"
    var isConnected = false
    var gatewayIp = "N/A"
    var dnsServers = emptyList<String>()
    var linkIp: String? = null
    var linkPrefix = 24

    try {
      val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
      val activeNet = cm?.activeNetwork
      val caps = if (activeNet != null) cm.getNetworkCapabilities(activeNet) else null
      val linkProps: LinkProperties? = if (activeNet != null) cm.getLinkProperties(activeNet) else null

      if (caps != null) {
        isConnected = true
        transportLabel = when {
          caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
          caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETHERNET"
          caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "CELLULAR"
          caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
          else -> "OTHER"
        }
      }

      if (linkProps != null) {
        val ipv4Link = linkProps.linkAddresses.firstOrNull { it.address is Inet4Address }
        if (ipv4Link != null) {
          linkIp = ipv4Link.address.hostAddress
          linkPrefix = ipv4Link.prefixLength.coerceIn(8, 32)
        }
        val gw = linkProps.routes
          .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
          ?.gateway?.hostAddress
        if (!gw.isNullOrBlank()) {
          gatewayIp = gw
        }
        dnsServers = linkProps.dnsServers
          .mapNotNull { it.hostAddress }
          .distinct()
      }
    } catch (_: Exception) {
      // Safe fallback in restricted test contexts
    }

    val nonLoopback = interfaces.firstOrNull { !it.isLoopback }
    val primaryIp = linkIp ?: nonLoopback?.ipAddress ?: "127.0.0.1"
    val primaryPrefix = if (linkIp != null) linkPrefix else (nonLoopback?.prefixLength ?: 30)
    val defaultCidr = computeNetworkCidr(primaryIp, primaryPrefix)
    val arpMap = readArpCacheSafely()

    val note = if (arpMap.isEmpty()) {
      "Android 10+ (API 29+) restricts /proc/net/arp and hardware MAC queries for non-system apps; host discovery uses active ICMP/TCP reachability probes."
    } else {
      "ARP cache readable (${arpMap.size} neighbor entries). Packet capture uses Android VpnService TUN."
    }

    return DeviceNetworkSnapshot(
      transportLabel = transportLabel,
      isConnected = isConnected,
      activeIp = primaryIp,
      defaultCidr = defaultCidr,
      gatewayIp = gatewayIp,
      dnsServers = dnsServers,
      interfaces = interfaces,
      arpEntries = arpMap,
      osLimitationsNote = note,
    )
  }

  fun readArpCacheSafely(): Map<String, String> {
    val result = linkedMapOf<String, String>()
    try {
      val arpFile = File("/proc/net/arp")
      if (!arpFile.exists() || !arpFile.canRead()) return result
      arpFile.bufferedReader().useLines { lines ->
        lines.drop(1).forEach { line ->
          val parts = line.trim().split(Regex("\\s+"))
          if (parts.size >= 4) {
            val ip = parts[0]
            val mac = parts[3]
            if (mac != "00:00:00:00:00:00") {
              result[ip] = mac.uppercase()
            }
          }
        }
      }
    } catch (_: Exception) {
      // Android 10+ denies /proc/net/arp read
    }
    return result
  }

  fun computeNetworkCidr(ip: String, prefix: Int): String {
    return try {
      val addr = InetAddress.getByName(ip).address
      if (addr.size != 4) return "$ip/$prefix"
      val ipInt = ((addr[0].toInt() and 0xFF) shl 24) or
        ((addr[1].toInt() and 0xFF) shl 16) or
        ((addr[2].toInt() and 0xFF) shl 8) or
        (addr[3].toInt() and 0xFF)
      val mask = if (prefix == 0) 0 else (-1 shl (32 - prefix))
      val netInt = ipInt and mask
      val netIp = "${(netInt ushr 24) and 0xFF}.${(netInt ushr 16) and 0xFF}.${(netInt ushr 8) and 0xFF}.${netInt and 0xFF}"
      "$netIp/$prefix"
    } catch (_: Exception) {
      "$ip/$prefix"
    }
  }
}
