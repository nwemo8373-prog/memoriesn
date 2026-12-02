package com.example.firebase

import androidx.annotation.Keep
import com.google.firebase.Timestamp
import com.google.firebase.firestore.DocumentId
import com.google.firebase.firestore.IgnoreExtraProperties
import com.google.firebase.firestore.ServerTimestamp

@Keep
@IgnoreExtraProperties
data class OperationLog(
  @DocumentId val id: String = "",
  val userId: String = "",
  val toolType: String = "AI_TERMINAL",
  val target: String = "",
  val status: String = "RUNNING",
  val summary: String = "",
  val findingsCount: Long = 0L,
  val severity: String = "INFO",
  @ServerTimestamp val createdAt: Timestamp? = null,
  @ServerTimestamp val updatedAt: Timestamp? = null,
)

@Keep
@IgnoreExtraProperties
data class SecurityReport(
  @DocumentId val id: String = "",
  val userId: String = "",
  val title: String = "",
  val toolType: String = "",
  val target: String = "",
  val riskScore: Long = 0L,
  val content: String = "",
  @ServerTimestamp val createdAt: Timestamp? = null,
  @ServerTimestamp val updatedAt: Timestamp? = null,
)
