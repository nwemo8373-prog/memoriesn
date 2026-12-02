package com.example.engine

import com.example.data.db.CapturedPacketEntity
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

object PacketParser {

  fun parseIpv4Packet(
    raw: ByteArray,
    length: Int = raw.size,
    sourceMode: String = "VPN_TUN",
    timestampMs: Long = System.currentTimeMillis(),
  ): CapturedPacketEntity? {
    if (length < 20) return null
    val version = (raw[0].toInt() ushr 4) and 0x0F
    if (version != 4) return null

    val ihl = (raw[0].toInt() and 0x0F) * 4
    if (ihl < 20 || length < ihl) return null

    val protoNum = raw[9].toInt() and 0xFF
    val srcIp = formatIpv4(raw, 12)
    val dstIp = formatIpv4(raw, 16)

    var srcPort = 0
    var dstPort = 0
    var protocol = when (protoNum) {
      1 -> "ICMP"
      6 -> "TCP"
      17 -> "UDP"
      else -> "IP($protoNum)"
    }
    var infoSummary = "$protocol $srcIp -> $dstIp"
    var payloadStart = ihl

    if (protoNum == 6 && length >= ihl + 20) {
      srcPort = u16(raw, ihl)
      dstPort = u16(raw, ihl + 2)
      val dataOffset = ((raw[ihl + 12].toInt() ushr 4) and 0x0F) * 4
      payloadStart = (ihl + dataOffset).coerceAtMost(length)
      val flags = decodeTcpFlags(raw[ihl + 13].toInt() and 0xFF)
      val payloadLen = (length - payloadStart).coerceAtLeast(0)

      if (payloadLen > 0) {
        val httpLine = extractHttpStartLine(raw, payloadStart, length)
        val tlsSni = if (httpLine == null) extractTlsSni(raw, payloadStart, length) else null
        when {
          httpLine != null -> {
            protocol = "HTTP"
            infoSummary = "$srcPort->$dstPort [$flags] $httpLine"
          }
          tlsSni != null -> {
            protocol = "TLS"
            infoSummary = "$srcPort->$dstPort TLS ClientHello SNI=$tlsSni"
          }
          srcPort == 443 || dstPort == 443 -> {
            protocol = "TLS"
            infoSummary = "$srcPort->$dstPort [$flags] TLS Record ($payloadLen B)"
          }
          else -> {
            infoSummary = "$srcPort->$dstPort [$flags] Len=$payloadLen"
          }
        }
      } else {
        infoSummary = "$srcPort->$dstPort [$flags] Len=0"
      }
    } else if (protoNum == 17 && length >= ihl + 8) {
      srcPort = u16(raw, ihl)
      dstPort = u16(raw, ihl + 2)
      payloadStart = ihl + 8
      val payloadLen = (length - payloadStart).coerceAtLeast(0)
      if (srcPort == 53 || dstPort == 53) {
        protocol = "DNS"
        val qname = extractDnsQuestionName(raw, payloadStart, length)
        infoSummary = if (qname != null) {
          "DNS ${if (dstPort == 53) "Query" else "Resp"} $qname"
        } else {
          "DNS $srcPort->$dstPort ($payloadLen B)"
        }
      } else {
        infoSummary = "UDP $srcPort->$dstPort Len=$payloadLen"
      }
    } else if (protoNum == 1 && length >= ihl + 4) {
      val icmpType = raw[ihl].toInt() and 0xFF
      val icmpCode = raw[ihl + 1].toInt() and 0xFF
      infoSummary = "ICMP type=$icmpType code=$icmpCode"
    }

    val previewBytes = raw.copyOfRange(0, length.coerceAtMost(256))
    val payloadPreview = if (payloadStart < length) {
      extractPrintableAscii(raw, payloadStart, length.coerceAtMost(payloadStart + 180))
    } else {
      ""
    }

    return CapturedPacketEntity(
      timestampMs = timestampMs,
      sourceMode = sourceMode,
      protocol = protocol,
      sourceIp = srcIp,
      sourcePort = srcPort,
      destIp = dstIp,
      destPort = dstPort,
      lengthBytes = length,
      infoSummary = infoSummary,
      payloadPreview = payloadPreview,
      hexDump = formatHexDump(previewBytes),
    )
  }

  fun parsePcapStream(input: InputStream, maxPackets: Int = 300): List<CapturedPacketEntity> {
    val all = input.readBytes()
    if (all.size < 24) throw IllegalArgumentException("File too small to be a valid .pcap capture.")

    val magicBe = ByteBuffer.wrap(all, 0, 4).order(ByteOrder.BIG_ENDIAN).int
    val magicLe = ByteBuffer.wrap(all, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
    val byteOrder = when {
      magicBe == 0xA1B2C3D4.toInt() || magicBe == 0xA1B23C4D.toInt() -> ByteOrder.BIG_ENDIAN
      magicLe == 0xA1B2C3D4.toInt() || magicLe == 0xA1B23C4D.toInt() -> ByteOrder.LITTLE_ENDIAN
      else -> throw IllegalArgumentException("Unsupported PCAP magic header (expected classic libpcap).")
    }

    val linkType = ByteBuffer.wrap(all, 20, 4).order(byteOrder).int
    var offset = 24
    val packets = mutableListOf<CapturedPacketEntity>()

    while (offset + 16 <= all.size && packets.size < maxPackets) {
      val hdr = ByteBuffer.wrap(all, offset, 16).order(byteOrder)
      val tsSec = hdr.int.toLong() and 0xFFFFFFFFL
      val tsUsec = hdr.int.toLong() and 0xFFFFFFFFL
      val inclLen = hdr.int
      hdr.int // origLen
      offset += 16
      if (inclLen <= 0 || offset + inclLen > all.size) break

      val rawFrame = all.copyOfRange(offset, offset + inclLen)
      offset += inclLen

      val ipBytes = when (linkType) {
        1 -> { // LINKTYPE_ETHERNET (14-byte header, EtherType 0x0800 = IPv4)
          if (rawFrame.size > 14 && u16(rawFrame, 12) == 0x0800) {
            rawFrame.copyOfRange(14, rawFrame.size)
          } else null
        }
        101 -> rawFrame // LINKTYPE_RAW (raw IP)
        else -> if (rawFrame.isNotEmpty() && ((rawFrame[0].toInt() ushr 4) and 0x0F) == 4) rawFrame else null
      }

      if (ipBytes != null) {
        parseIpv4Packet(
          raw = ipBytes,
          length = ipBytes.size,
          sourceMode = "PCAP_IMPORT",
          timestampMs = tsSec * 1000L + (tsUsec / 1000L),
        )?.let { packets += it }
      }
    }
    return packets
  }

  fun buildSyntheticIpv4TcpFrame(
    srcIp: String,
    srcPort: Int,
    dstIp: String,
    dstPort: Int,
    payload: ByteArray,
  ): ByteArray {
    val totalLen = 40 + payload.size
    val buf = ByteArray(totalLen)
    buf[0] = 0x45.toByte() // IPv4, IHL=5 (20 bytes)
    buf[2] = ((totalLen ushr 8) and 0xFF).toByte()
    buf[3] = (totalLen and 0xFF).toByte()
    buf[8] = 64.toByte() // TTL
    buf[9] = 6.toByte() // TCP
    val srcParts = srcIp.split('.').map { it.toIntOrNull()?.toByte() ?: 0 }
    val dstParts = dstIp.split('.').map { it.toIntOrNull()?.toByte() ?: 0 }
    if (srcParts.size == 4) for (i in 0..3) buf[12 + i] = srcParts[i]
    if (dstParts.size == 4) for (i in 0..3) buf[16 + i] = dstParts[i]
    buf[20] = ((srcPort ushr 8) and 0xFF).toByte()
    buf[21] = (srcPort and 0xFF).toByte()
    buf[22] = ((dstPort ushr 8) and 0xFF).toByte()
    buf[23] = (dstPort and 0xFF).toByte()
    buf[32] = 0x50.toByte() // Data offset = 5 (20 bytes)
    buf[33] = 0x18.toByte() // PSH + ACK
    System.arraycopy(payload, 0, buf, 40, payload.size)
    return buf
  }

  fun formatHexDump(bytes: ByteArray): String {
    val sb = StringBuilder()
    var i = 0
    while (i < bytes.size) {
      val end = (i + 16).coerceAtMost(bytes.size)
      sb.append("%04X: ".format(i))
      for (j in i until i + 16) {
        if (j < end) sb.append("%02X ".format(bytes[j]))
        else sb.append("   ")
      }
      sb.append("| ")
      for (j in i until end) {
        val c = bytes[j].toInt() and 0xFF
        sb.append(if (c in 32..126) c.toChar() else '.')
      }
      if (end < bytes.size) sb.append('\n')
      i += 16
    }
    return sb.toString()
  }

  internal fun extractDnsQuestionName(raw: ByteArray, start: Int, end: Int): String? {
    if (start + 12 >= end) return null
    var idx = start + 12
    val labels = mutableListOf<String>()
    while (idx < end) {
      val len = raw[idx].toInt() and 0xFF
      if (len == 0) break
      if ((len and 0xC0) == 0xC0) break
      idx++
      if (idx + len > end) return null
      labels += String(raw, idx, len, Charsets.US_ASCII)
      idx += len
    }
    return if (labels.isNotEmpty()) labels.joinToString(".") else null
  }

  internal fun extractHttpStartLine(raw: ByteArray, start: Int, end: Int): String? {
    val maxEnd = (start + 96).coerceAtMost(end)
    val snippet = String(raw, start, maxEnd - start, Charsets.US_ASCII)
    val firstLine = snippet.lineSequence().firstOrNull()?.trim() ?: return null
    val prefixes = listOf("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "HTTP/1.")
    return if (prefixes.any { firstLine.startsWith(it) }) firstLine else null
  }

  internal fun extractTlsSni(raw: ByteArray, start: Int, end: Int): String? {
    // TLS Handshake (0x16), ClientHello (0x01)
    if (start + 43 >= end) return null
    if ((raw[start].toInt() and 0xFF) != 0x16) return null
    if ((raw[start + 5].toInt() and 0xFF) != 0x01) return null
    // Scan conservatively for SNI extension (0x00 0x00)
    var pos = start + 43
    if (pos >= end) return null
    val sessionIdLen = raw[pos].toInt() and 0xFF
    pos += 1 + sessionIdLen
    if (pos + 2 > end) return null
    val cipherLen = u16(raw, pos)
    pos += 2 + cipherLen
    if (pos + 1 > end) return null
    val compLen = raw[pos].toInt() and 0xFF
    pos += 1 + compLen
    if (pos + 2 > end) return null
    val extTotalLen = u16(raw, pos)
    pos += 2
    val extEnd = (pos + extTotalLen).coerceAtMost(end)
    while (pos + 4 <= extEnd) {
      val extType = u16(raw, pos)
      val extLen = u16(raw, pos + 2)
      pos += 4
      if (pos + extLen > extEnd) break
      if (extType == 0x0000 && extLen >= 5) {
        val nameType = raw[pos + 2].toInt() and 0xFF
        val nameLen = u16(raw, pos + 3)
        if (nameType == 0 && pos + 5 + nameLen <= extEnd) {
          return String(raw, pos + 5, nameLen, Charsets.US_ASCII)
        }
      }
      pos += extLen
    }
    return null
  }

  private fun extractPrintableAscii(raw: ByteArray, start: Int, end: Int): String {
    val sb = StringBuilder()
    for (i in start until end) {
      val c = raw[i].toInt() and 0xFF
      if (c in 32..126 || c == 10 || c == 13) sb.append(c.toChar())
      else sb.append('.')
    }
    return sb.toString().trim()
  }

  private fun decodeTcpFlags(flags: Int): String {
    val names = mutableListOf<String>()
    if ((flags and 0x02) != 0) names += "SYN"
    if ((flags and 0x10) != 0) names += "ACK"
    if ((flags and 0x08) != 0) names += "PSH"
    if ((flags and 0x01) != 0) names += "FIN"
    if ((flags and 0x04) != 0) names += "RST"
    return if (names.isEmpty()) "NONE" else names.joinToString(",")
  }

  private fun formatIpv4(raw: ByteArray, offset: Int): String =
    "${raw[offset].toInt() and 0xFF}.${raw[offset + 1].toInt() and 0xFF}.${raw[offset + 2].toInt() and 0xFF}.${raw[offset + 3].toInt() and 0xFF}"

  private fun u16(raw: ByteArray, offset: Int): Int =
    ((raw[offset].toInt() and 0xFF) shl 8) or (raw[offset + 1].toInt() and 0xFF)
}
