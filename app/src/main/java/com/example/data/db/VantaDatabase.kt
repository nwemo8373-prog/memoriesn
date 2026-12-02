package com.example.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
  entities = [
    DiscoveredHostEntity::class,
    PortResultEntity::class,
    CapturedPacketEntity::class,
    MitmExchangeEntity::class,
    WebAuditEntity::class,
    ApkReportEntity::class,
    TerminalLogEntity::class,
  ],
  version = 1,
  exportSchema = false,
)
abstract class VantaDatabase : RoomDatabase() {
  abstract fun hostDao(): HostDao
  abstract fun portDao(): PortDao
  abstract fun packetDao(): PacketDao
  abstract fun mitmDao(): MitmDao
  abstract fun webAuditDao(): WebAuditDao
  abstract fun apkReportDao(): ApkReportDao
  abstract fun terminalLogDao(): TerminalLogDao

  companion object {
    @Volatile
    private var INSTANCE: VantaDatabase? = null

    fun getInstance(context: Context): VantaDatabase =
      INSTANCE ?: synchronized(this) {
        INSTANCE ?: Room.databaseBuilder(
          context.applicationContext,
          VantaDatabase::class.java,
          "vanta_hacker_x.db",
        ).build().also { INSTANCE = it }
      }
  }
}
