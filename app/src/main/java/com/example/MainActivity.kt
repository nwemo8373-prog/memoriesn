package com.example

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.credentials.CredentialManager
import androidx.lifecycle.ViewModelProvider.AndroidViewModelFactory.Companion.APPLICATION_KEY
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.data.db.VantaDatabase
import com.example.data.repository.VantaWorkbenchRepository
import com.example.engine.NetPulseVpnService
import com.example.firebase.CloudSyncRepository
import com.example.firebase.configureAppCheck
import com.example.ui.auth.AuthScreen
import com.example.ui.auth.signOutVanta
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.NetworkAndPortsScreen
import com.example.ui.screens.ReportsAndAiScreen
import com.example.ui.screens.TrafficAndMitmScreen
import com.example.ui.screens.WebAndApkScreen
import com.example.ui.theme.BloodRedBright
import com.example.ui.theme.VantaBlack
import com.example.ui.theme.VantaCharcoal800
import com.example.ui.theme.VantaCharcoal900
import com.example.ui.theme.VantaTheme
import com.example.ui.viewmodel.VantaViewModel
import com.google.firebase.Firebase
import com.google.firebase.FirebaseApp
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth

private data class VantaDestination(
  val route: String,
  val label: String,
  val icon: ImageVector,
)

private val VantaDestinations = listOf(
  VantaDestination("dashboard", "القيادة", Icons.Filled.Dashboard),
  VantaDestination("network", "الشبكة", Icons.Filled.Lan),
  VantaDestination("traffic", "الحزم وMITM", Icons.Filled.Hub),
  VantaDestination("auditor", "ويب وAPK", Icons.Filled.Security),
  VantaDestination("reports", "التقارير", Icons.Filled.Assessment),
)

class MainActivity : ComponentActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    configureAppCheck(this, intent)
    enableEdgeToEdge()
    setContent {
      VantaTheme {
        AppContent()
      }
    }
  }
}

@Composable
fun AppContent() {
  val context = LocalContext.current
  val firebaseReady = remember(context) { FirebaseApp.getApps(context).isNotEmpty() }
  if (!firebaseReady) {
    VantaWorkbenchShell(currentUserId = "local-device")
    return
  }

  val auth = remember { Firebase.auth }
  var currentUser by remember { mutableStateOf(auth.currentUser) }
  DisposableEffect(auth) {
    val listener = FirebaseAuth.AuthStateListener { firebaseAuth ->
      currentUser = firebaseAuth.currentUser
    }
    auth.addAuthStateListener(listener)
    onDispose { auth.removeAuthStateListener(listener) }
  }

  val user = currentUser
  if (user == null) {
    AuthScreen(onAuthSuccess = { currentUser = auth.currentUser })
  } else {
    key(user.uid) {
      VantaWorkbenchShell(currentUserId = user.uid)
    }
  }
}

@Composable
fun VantaWorkbenchShell(currentUserId: String) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()
  val credentialManager = remember(context) { CredentialManager.create(context) }

  val viewModel: VantaViewModel = viewModel(
    key = currentUserId,
    factory = viewModelFactory {
      initializer {
        val app = checkNotNull(this[APPLICATION_KEY])
        val db = VantaDatabase.getInstance(app)
        val cloud = CloudSyncRepository(app)
        val repo = VantaWorkbenchRepository(app, db, cloud)
        VantaViewModel(repo, currentUserId)
      }
    },
  )

  val uiState by viewModel.uiState.collectAsStateWithLifecycle()
  val hosts by viewModel.hosts.collectAsStateWithLifecycle()
  val ports by viewModel.ports.collectAsStateWithLifecycle()
  val packets by viewModel.packets.collectAsStateWithLifecycle()
  val mitmExchanges by viewModel.mitmExchanges.collectAsStateWithLifecycle()
  val webAudits by viewModel.webAudits.collectAsStateWithLifecycle()
  val apkReports by viewModel.apkReports.collectAsStateWithLifecycle()
  val terminalLogs by viewModel.terminalLogs.collectAsStateWithLifecycle()
  val mitmStatus by viewModel.mitmStatus.collectAsStateWithLifecycle()
  val isVpnCapturing by viewModel.isVpnCapturing.collectAsStateWithLifecycle()
  val cloudOperations by viewModel.cloudOperations.collectAsStateWithLifecycle()
  val cloudReports by viewModel.cloudReports.collectAsStateWithLifecycle()

  val navController = rememberNavController()
  val backStackEntry by navController.currentBackStackEntryAsState()
  val currentRoute = backStackEntry?.destination?.route ?: "dashboard"
  val snackbarHostState = remember { SnackbarHostState() }

  LaunchedEffect(uiState.statusBanner) {
    uiState.statusBanner?.let { msg ->
      snackbarHostState.showSnackbar(msg)
      viewModel.dismissBanner()
    }
  }

  val vpnConsentLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.StartActivityForResult()
  ) { result ->
    if (result.resultCode == Activity.RESULT_OK) {
      val startIntent = Intent(context, NetPulseVpnService::class.java).apply {
        action = NetPulseVpnService.ACTION_START
      }
      context.startService(startIntent)
    }
  }

  val pcapPickerLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.OpenDocument()
  ) { uri ->
    if (uri != null) viewModel.importPcapUri(uri)
  }

  val apkPickerLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.OpenDocument()
  ) { uri ->
    if (uri != null) {
      viewModel.analyzeApkUri(uri, uri.lastPathSegment ?: "selected.apk")
    }
  }

  val jsonExportLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.CreateDocument("application/json")
  ) { uri ->
    if (uri != null) {
      context.contentResolver.openOutputStream(uri)?.use { out ->
        out.write(viewModel.buildExportJsonString().toByteArray(Charsets.UTF_8))
      }
    }
  }

  fun toggleVpnCapture() {
    if (isVpnCapturing) {
      val stopIntent = Intent(context, NetPulseVpnService::class.java).apply {
        action = NetPulseVpnService.ACTION_STOP
      }
      context.startService(stopIntent)
    } else {
      val prepareIntent = VpnService.prepare(context)
      if (prepareIntent != null) {
        vpnConsentLauncher.launch(prepareIntent)
      } else {
        val startIntent = Intent(context, NetPulseVpnService::class.java).apply {
          action = NetPulseVpnService.ACTION_START
        }
        context.startService(startIntent)
      }
    }
  }

  BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
    val useRail = maxWidth >= 680.dp

    Scaffold(
      containerColor = VantaBlack,
      snackbarHost = { SnackbarHost(snackbarHostState) },
      bottomBar = {
        if (!useRail) {
          NavigationBar(containerColor = VantaCharcoal900) {
            VantaDestinations.forEach { dest ->
              NavigationBarItem(
                selected = currentRoute == dest.route,
                onClick = {
                  navController.navigate(dest.route) {
                    popUpTo("dashboard") { saveState = true }
                    launchSingleTop = true
                    restoreState = true
                  }
                },
                icon = { Icon(dest.icon, contentDescription = dest.label) },
                label = { Text(dest.label, style = MaterialTheme.typography.labelSmall, maxLines = 1) },
                colors = NavigationBarItemDefaults.colors(
                  selectedIconColor = BloodRedBright,
                  selectedTextColor = BloodRedBright,
                  indicatorColor = VantaCharcoal800,
                ),
                modifier = Modifier.testTag("nav_${dest.route}"),
              )
            }
          }
        }
      },
    ) { innerPadding ->
      Row(
        modifier = Modifier
          .fillMaxSize()
          .padding(innerPadding),
      ) {
        if (useRail) {
          NavigationRail(containerColor = VantaCharcoal900) {
            VantaDestinations.forEach { dest ->
              NavigationRailItem(
                selected = currentRoute == dest.route,
                onClick = {
                  navController.navigate(dest.route) {
                    popUpTo("dashboard") { saveState = true }
                    launchSingleTop = true
                    restoreState = true
                  }
                },
                icon = { Icon(dest.icon, contentDescription = dest.label) },
                label = { Text(dest.label, style = MaterialTheme.typography.labelSmall) },
                modifier = Modifier.testTag("rail_${dest.route}"),
              )
            }
          }
        }

        NavHost(
          navController = navController,
          startDestination = "dashboard",
          modifier = Modifier.weight(1f),
        ) {
          composable("dashboard") {
            DashboardScreen(
              uiState = uiState,
              hosts = hosts,
              ports = ports,
              packetsCount = packets.size,
              mitmCount = mitmExchanges.size,
              terminalLogs = terminalLogs,
              onRefreshNetwork = viewModel::refreshNetworkSnapshot,
              onTerminalInputChange = viewModel::updateTerminalInput,
              onSubmitTerminal = viewModel::submitTerminalCommand,
              onClearTerminal = viewModel::clearTerminalLogs,
              onNavigateTab = { targetRoute ->
                navController.navigate(targetRoute) {
                  popUpTo("dashboard") { saveState = true }
                  launchSingleTop = true
                  restoreState = true
                }
              },
            )
          }

          composable("network") {
            NetworkAndPortsScreen(
              uiState = uiState,
              hosts = hosts,
              ports = ports,
              onCidrChange = viewModel::updateCidrInput,
              onStartNetworkScan = { viewModel.startNetworkScan() },
              onStopNetworkScan = viewModel::stopNetworkScan,
              onClearHosts = viewModel::clearHosts,
              onPortTargetChange = viewModel::updatePortTargetInput,
              onCustomPortsChange = viewModel::updateCustomPortsInput,
              onSelectPortPreset = viewModel::selectPortPreset,
              onStartPortScan = { viewModel.startPortScan() },
              onStopPortScan = viewModel::stopPortScan,
              onClearPorts = viewModel::clearPorts,
              onQuickPortScanHost = { hostIp ->
                viewModel.updatePortTargetInput(hostIp)
                viewModel.startPortScan(overrideHost = hostIp)
              },
            )
          }

          composable("traffic") {
            TrafficAndMitmScreen(
              uiState = uiState,
              packets = packets,
              mitmExchanges = mitmExchanges,
              mitmStatus = mitmStatus,
              isVpnCapturing = isVpnCapturing,
              onToggleVpnCapture = ::toggleVpnCapture,
              onImportPcap = { pcapPickerLauncher.launch(arrayOf("*/*")) },
              onClearPackets = viewModel::clearPackets,
              onPacketFilterChange = viewModel::updatePacketFilter,
              onPacketSearchChange = viewModel::updatePacketSearch,
              onSelectPacket = viewModel::selectPacket,
              onToggleMitmLab = viewModel::toggleMitmLab,
              onMitmModeChange = viewModel::updateMitmMode,
              onMitmRuleChange = viewModel::updateMitmRule,
              onMitmMethodChange = viewModel::updateMitmMethod,
              onMitmPathChange = viewModel::updateMitmPath,
              onMitmBodyChange = viewModel::updateMitmBody,
              onExecuteMitmExchange = viewModel::executeMitmExchange,
              onClearMitmExchanges = viewModel::clearMitmExchanges,
            )
          }

          composable("auditor") {
            WebAndApkScreen(
              uiState = uiState,
              webAudits = webAudits,
              apkReports = apkReports,
              onWebUrlChange = viewModel::updateWebUrlInput,
              onRunWebAudit = { viewModel.runWebAudit() },
              onClearWebAudits = viewModel::clearWebAudits,
              onPickApkFile = { apkPickerLauncher.launch(arrayOf("application/vnd.android.package-archive", "*/*")) },
              onAnalyzeSelfApk = viewModel::analyzeSelfApk,
              onClearApkReports = viewModel::clearApkReports,
            )
          }

          composable("reports") {
            ReportsAndAiScreen(
              uiState = uiState,
              cloudOperations = cloudOperations,
              cloudReports = cloudReports,
              summaryPreview = viewModel.buildConsolidatedSummary(),
              onAnalyzeWithAi = {
                viewModel.analyzeLatestResultsWithAi(
                  moduleTitle = "VANTA HACKER X Consolidated Telemetry",
                  rawData = viewModel.buildConsolidatedSummary(),
                )
              },
              onSaveReportToCloud = { viewModel.saveCurrentReportToCloud() },
              onExportJson = { jsonExportLauncher.launch("vanta_hacker_x_report.json") },
              onDeleteOperation = viewModel::deleteCloudOperation,
              onDeleteReport = viewModel::deleteCloudReport,
              onSignOut = { signOutVanta(credentialManager, scope) },
            )
          }
        }
      }
    }
  }
}
