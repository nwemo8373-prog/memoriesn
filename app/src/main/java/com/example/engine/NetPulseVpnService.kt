package com.example.engine

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import com.example.data.db.CapturedPacketEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream

object PacketCaptureBus {
  private val _isVpnCapturing = MutableStateFlow(false)
  val isVpnCapturing: StateFlow<Boolean> = _isVpnCapturing.asStateFlow()

  private val _packets = MutableSharedFlow<CapturedPacketEntity>(extraBufferCapacity = 128)
  val packets: SharedFlow<CapturedPacketEntity> = _packets.asSharedFlow()

  fun setCapturing(active: Boolean) {
    _isVpnCapturing.value = active
  }

  fun emitPacket(packet: CapturedPacketEntity) {
    _packets.tryEmit(packet)
  }
}

class NetPulseVpnService : VpnService() {

  companion object {
    const val ACTION_START = "com.example.vpn.START"
    const val ACTION_STOP = "com.example.vpn.STOP"
    private const val TAG = "VantaVpnService"
  }

  private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private var tunInterface: ParcelFileDescriptor? = null
  private var readerJob: Job? = null

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    when (intent?.action) {
      ACTION_STOP -> {
        stopCapture()
        stopSelf()
        return START_NOT_STICKY
      }
      else -> startCapture()
    }
    return START_STICKY
  }

  private fun startCapture() {
    if (readerJob?.isActive == true) return
    try {
      val builder = Builder()
        .setSession("Vanta Hacker X Packet Tap")
        .addAddress("10.8.0.2", 32)
        .addRoute("0.0.0.0", 0)
        .setMtu(1500)
      try {
        builder.addDisallowedApplication(packageName)
      } catch (_: Exception) {
        // Ignore if disallowed package lookup fails in test context
      }

      val pfd = builder.establish() ?: run {
        Log.e(TAG, "VpnService.Builder.establish() returned null")
        PacketCaptureBus.setCapturing(false)
        stopSelf()
        return
      }

      tunInterface = pfd
      PacketCaptureBus.setCapturing(true)

      readerJob = serviceScope.launch {
        val input = FileInputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32768)
        try {
          while (isActive) {
            val readLen = input.read(buffer)
            if (readLen > 0) {
              PacketParser.parseIpv4Packet(buffer, readLen, sourceMode = "VPN_TUN")?.let { packet ->
                PacketCaptureBus.emitPacket(packet)
              }
            }
          }
        } catch (e: Exception) {
          Log.w(TAG, "TUN packet read ended: ${e.message}")
        } finally {
          PacketCaptureBus.setCapturing(false)
        }
      }
    } catch (e: Exception) {
      Log.e(TAG, "Failed to establish VPN TUN interface", e)
      PacketCaptureBus.setCapturing(false)
      stopSelf()
    }
  }

  private fun stopCapture() {
    readerJob?.cancel()
    readerJob = null
    try {
      tunInterface?.close()
    } catch (_: Exception) {
    }
    tunInterface = null
    PacketCaptureBus.setCapturing(false)
  }

  override fun onDestroy() {
    stopCapture()
    serviceScope.cancel()
    super.onDestroy()
  }
}
