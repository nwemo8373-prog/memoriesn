package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.db.DiscoveredHostEntity
import com.example.data.db.PortResultEntity
import com.example.data.db.VantaDatabase
import com.example.engine.ApkAnalyzerEngine
import com.example.engine.DeviceNetworkInfoProvider
import com.example.ui.auth.AuthScreen
import com.example.ui.theme.VantaTheme
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ExampleRobolectricTest {

  @get:Rule
  val composeTestRule = createComposeRule()

  private lateinit var db: VantaDatabase

  @Before
  fun setup() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    db = Room.inMemoryDatabaseBuilder(context, VantaDatabase::class.java)
      .allowMainThreadQueries()
      .build()
  }

  @After
  fun tearDown() {
    db.close()
  }

  @Test
  fun `app name matches Vanta Hacker X`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    assertEquals("Vanta Hacker X", context.getString(R.string.app_name))
  }

  @Test
  fun `room database persists hosts and port scan results`() = runTest {
    db.hostDao().upsertHosts(
      listOf(
        DiscoveredHostEntity(
          ipAddress = "127.0.0.1",
          hostname = "localhost",
          macAddress = "LOCAL_DEVICE",
          interfaceName = "lo",
          latencyMs = 2L,
          isGateway = false,
          isReachable = true,
          openHintPorts = "8080",
        )
      )
    )
    val storedHosts = db.hostDao().observeHosts().first()
    assertEquals(1, storedHosts.size)
    assertEquals("127.0.0.1", storedHosts.first().ipAddress)

    db.portDao().insertPorts(
      listOf(
        PortResultEntity(
          targetHost = "127.0.0.1",
          port = 8080,
          protocol = "TCP",
          state = "OPEN",
          serviceName = "HTTP-Proxy",
          banner = "HTTP/1.1 200 OK",
          latencyMs = 3L,
        )
      )
    )
    val storedPorts = db.portDao().observePorts().first()
    assertEquals(1, storedPorts.size)
    assertEquals("OPEN", storedPorts.first().state)
  }

  @Test
  fun `device network snapshot reads real loopback interface`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val snapshot = DeviceNetworkInfoProvider.captureSnapshot(context)
    assertTrue(snapshot.activeIp.isNotBlank())
    assertTrue(snapshot.defaultCidr.contains('/'))
  }

  @Test
  fun `auth screen renders interactive google sign in button`() {
    composeTestRule.setContent {
      VantaTheme {
        AuthScreen(onAuthSuccess = {})
      }
    }
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("google_sign_in_button").assertIsDisplayed()
  }

  @Test
  fun `apk analyzer computes real sha256 dex count and abi entries from apk archive`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val tempApk = File.createTempFile("vanta_unit_", ".apk", context.cacheDir)
    try {
      ZipOutputStream(tempApk.outputStream()).use { zos ->
        zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
        zos.write("manifest-placeholder".toByteArray())
        zos.closeEntry()
        zos.putNextEntry(ZipEntry("classes.dex"))
        zos.write(byteArrayOf(0x64, 0x65, 0x78, 0x0A))
        zos.closeEntry()
        zos.putNextEntry(ZipEntry("classes2.dex"))
        zos.write(byteArrayOf(0x64, 0x65, 0x78, 0x0A))
        zos.closeEntry()
        zos.putNextEntry(ZipEntry("lib/arm64-v8a/libvanta.so"))
        zos.write(byteArrayOf(0x7F, 0x45, 0x4C, 0x46))
        zos.closeEntry()
      }

      val report = ApkAnalyzerEngine().analyzeApkFile(context, tempApk, "sample_probe.apk")
      assertEquals("sample_probe.apk", report.displayName)
      assertEquals(64, report.sha256Hash.length)
      assertTrue(report.flagsSummary.contains("2 DEX file(s)"))
      assertTrue(report.flagsSummary.contains("arm64-v8a"))
    } finally {
      tempApk.delete()
    }
  }
}
