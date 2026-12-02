package com.example.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface HostDao {
  @Query("SELECT * FROM discovered_hosts ORDER BY isGateway DESC, latencyMs ASC")
  fun observeHosts(): Flow<List<DiscoveredHostEntity>>

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun upsertHosts(hosts: List<DiscoveredHostEntity>)

  @Query("DELETE FROM discovered_hosts")
  suspend fun clearHosts()
}

@Dao
interface PortDao {
  @Query("SELECT * FROM port_results ORDER BY scannedAt DESC, port ASC LIMIT 500")
  fun observePorts(): Flow<List<PortResultEntity>>

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun insertPorts(results: List<PortResultEntity>)

  @Query("DELETE FROM port_results WHERE targetHost = :host")
  suspend fun clearPortsForHost(host: String)

  @Query("DELETE FROM port_results")
  suspend fun clearAllPorts()
}

@Dao
interface PacketDao {
  @Query("SELECT * FROM captured_packets ORDER BY id DESC LIMIT 400")
  fun observePackets(): Flow<List<CapturedPacketEntity>>

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun insertPacket(packet: CapturedPacketEntity): Long

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun insertPackets(packets: List<CapturedPacketEntity>)

  @Query("DELETE FROM captured_packets")
  suspend fun clearPackets()
}

@Dao
interface MitmDao {
  @Query("SELECT * FROM mitm_exchanges ORDER BY id DESC LIMIT 100")
  fun observeExchanges(): Flow<List<MitmExchangeEntity>>

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun insertExchange(exchange: MitmExchangeEntity): Long

  @Query("DELETE FROM mitm_exchanges")
  suspend fun clearExchanges()
}

@Dao
interface WebAuditDao {
  @Query("SELECT * FROM web_audits ORDER BY auditedAt DESC LIMIT 50")
  fun observeAudits(): Flow<List<WebAuditEntity>>

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun insertAudit(audit: WebAuditEntity): Long

  @Query("DELETE FROM web_audits")
  suspend fun clearAudits()
}

@Dao
interface ApkReportDao {
  @Query("SELECT * FROM apk_reports ORDER BY analyzedAt DESC LIMIT 50")
  fun observeReports(): Flow<List<ApkReportEntity>>

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun insertReport(report: ApkReportEntity): Long

  @Query("DELETE FROM apk_reports")
  suspend fun clearReports()
}

@Dao
interface TerminalLogDao {
  @Query("SELECT * FROM terminal_logs ORDER BY id ASC LIMIT 300")
  fun observeLogs(): Flow<List<TerminalLogEntity>>

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun insertLog(log: TerminalLogEntity): Long

  @Query("DELETE FROM terminal_logs")
  suspend fun clearLogs()
}
