package com.example

import com.example.engine.IsolatedMitmLabEngine
import com.example.engine.NetworkScannerEngine
import com.example.engine.PacketParser
import com.example.engine.PortScannerEngine
import com.example.engine.TerminalCommandIntent
import com.example.engine.VantaAiCommandEngine
import com.example.engine.WebSecurityAuditEngine
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.concurrent.thread

class VantaEnginesTest {

  @Test
  fun `network scanner expands CIDR and detects live loopback server`() = runBlocking {
    val scanner = NetworkScannerEngine()
    val targets = scanner.expandCidrTargets("192.168.1.0/29")
    assertEquals(listOf("192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5", "192.168.1.6"), targets)

    ServerSocket(0, 5, InetAddress.getLoopbackAddress()).use { server ->
      val activeScanner = NetworkScannerEngine(probePorts = listOf(server.localPort))
      val acceptThread = thread {
        try {
          server.accept().close()
        } catch (_: Exception) {
        }
      }
      val progress = activeScanner.scanCidrStream("127.0.0.1/32", localIp = "127.0.0.1").toList()
      acceptThread.join(1500)
      assertEquals(1, progress.size)
      val host = progress.first().discoveredHost
      assertNotNull(host)
      assertEquals("127.0.0.1", host!!.ipAddress)
      assertTrue(host.isReachable)
    }
  }

  @Test
  fun `port scanner detects real open port with banner and closed port`() = runBlocking {
    val openServer = ServerSocket(0, 5, InetAddress.getLoopbackAddress())
    val openPort = openServer.localPort
    val closedSocket = ServerSocket(0, 5, InetAddress.getLoopbackAddress())
    val closedPort = closedSocket.localPort
    closedSocket.close()

    val serverThread = thread {
      try {
        openServer.accept().use { client ->
          client.getOutputStream().write("SSH-2.0-VantaLab\r\n".toByteArray())
          client.getOutputStream().flush()
        }
      } catch (_: Exception) {
      }
    }

    val scanner = PortScannerEngine()
    val parsed = scanner.parsePortSpecification("$openPort,$closedPort")
    assertEquals(listOf(openPort, closedPort), parsed)

    val results = scanner.scanPortsStream("127.0.0.1", parsed, timeoutMs = 600).toList().map { it.result }
    openServer.close()
    serverThread.join(1500)

    val openRes = results.first { it.port == openPort }
    val closedRes = results.first { it.port == closedPort }
    assertEquals("OPEN", openRes.state)
    assertTrue(openRes.banner.contains("SSH-2.0-VantaLab"))
    assertEquals("CLOSED", closedRes.state)
  }

  @Test
  fun `packet parser decodes HTTP over IPv4 TCP and libpcap stream`() {
    val httpPayload = "GET /api/v1/status HTTP/1.1\r\nHost: vanta.local\r\n\r\n".toByteArray()
    val rawIpFrame = PacketParser.buildSyntheticIpv4TcpFrame(
      srcIp = "10.0.0.5",
      srcPort = 54321,
      dstIp = "10.0.0.1",
      dstPort = 80,
      payload = httpPayload,
    )

    val parsed = PacketParser.parseIpv4Packet(rawIpFrame, sourceMode = "LAB_TAP")
    assertNotNull(parsed)
    assertEquals("HTTP", parsed!!.protocol)
    assertEquals("10.0.0.5", parsed.sourceIp)
    assertEquals("10.0.0.1", parsed.destIp)
    assertEquals(54321, parsed.sourcePort)
    assertEquals(80, parsed.destPort)
    assertTrue(parsed.infoSummary.contains("GET /api/v1/status"))
    assertTrue(parsed.hexDump.contains("0000:"))

    // Build real classic libpcap (LINKTYPE_RAW = 101) binary stream
    val pcapOut = ByteArrayOutputStream()
    val globalHdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
    globalHdr.putInt(0xA1B2C3D4.toInt())
    globalHdr.putShort(2)
    globalHdr.putShort(4)
    globalHdr.putInt(0)
    globalHdr.putInt(0)
    globalHdr.putInt(65535)
    globalHdr.putInt(101) // LINKTYPE_RAW
    pcapOut.write(globalHdr.array())

    val pktHdr = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
    pktHdr.putInt(1700000000)
    pktHdr.putInt(123000)
    pktHdr.putInt(rawIpFrame.size)
    pktHdr.putInt(rawIpFrame.size)
    pcapOut.write(pktHdr.array())
    pcapOut.write(rawIpFrame)

    val pcapPackets = PacketParser.parsePcapStream(ByteArrayInputStream(pcapOut.toByteArray()))
    assertEquals(1, pcapPackets.size)
    assertEquals("PCAP_IMPORT", pcapPackets.first().sourceMode)
    assertEquals("HTTP", pcapPackets.first().protocol)
  }

  @Test
  fun `isolated MITM lab intercepts injects header tampers body and verifies strict TLS block`() = runBlocking {
    val lab = IsolatedMitmLabEngine()
    try {
      val status = lab.startLab()
      assertTrue(status.isRunning)
      assertTrue(status.proxyPort > 0)
      assertTrue(status.targetPort > 0)

      val injected = lab.executeExchange(
        mode = "PLAINTEXT_HTTP",
        method = "POST",
        path = "/api/session",
        requestBody = """{"test":1}""",
        rule = "INJECT_HEADER",
      )
      assertEquals(200, injected.responseCode)
      assertTrue(injected.intercepted)
      assertTrue(injected.modified)
      assertTrue(injected.responseBody.contains("inspected-loopback"))

      val tampered = lab.executeExchange(
        mode = "PLAINTEXT_HTTP",
        method = "GET",
        path = "/api/health",
        requestBody = "",
        rule = "TAMPER_BODY",
      )
      assertEquals(200, tampered.responseCode)
      assertTrue(tampered.modified)
      assertTrue(tampered.responseBody.contains("VANTA_MITM_LAB"))

      val tlsCheck = lab.executeExchange(
        mode = "STRICT_TLS",
        method = "GET",
        path = "/api/session",
        requestBody = "",
        rule = "OBSERVE",
      )
      assertTrue(tlsCheck.tlsBlocked)
      assertFalse(tlsCheck.intercepted)
    } finally {
      lab.stopLab()
    }
  }

  @Test
  fun `web auditor evaluates real HTTP target and command parser routes commands`() = runBlocking {
    val server = ServerSocket(0, 5, InetAddress.getLoopbackAddress())
    val port = server.localPort
    val serverThread = thread {
      repeat(3) {
        try {
          server.accept().use { sock ->
            val body = """{"ok":true}"""
            val resp = "HTTP/1.1 200 OK\r\nServer: TestHttpd\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
            sock.getOutputStream().write(resp.toByteArray())
            sock.getOutputStream().flush()
          }
        } catch (_: Exception) {
        }
      }
    }

    val auditor = WebSecurityAuditEngine()
    val audit = auditor.auditUrl("http://127.0.0.1:$port")
    server.close()
    serverThread.join(1500)

    assertEquals(200, audit.httpStatus)
    assertTrue(audit.missingHeaders.contains("Content-Security-Policy"))
    assertTrue(audit.riskScore > 0)

    val aiEngine = VantaAiCommandEngine()
    assertTrue(aiEngine.parseStructuredCommand("scan network") is TerminalCommandIntent.ScanNetwork)
    val portCmd = aiEngine.parseStructuredCommand("scan ports 192.168.1.1 22,80") as TerminalCommandIntent.ScanPorts
    assertEquals("192.168.1.1", portCmd.host)
    assertEquals("22,80", portCmd.portsSpec)
    assertTrue(aiEngine.parseStructuredCommand("capture test traffic") is TerminalCommandIntent.CaptureTestTraffic)
    assertTrue(aiEngine.parseStructuredCommand("analyze apk") is TerminalCommandIntent.AnalyzeApk)
  }
}
