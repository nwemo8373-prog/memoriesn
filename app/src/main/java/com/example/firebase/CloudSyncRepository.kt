package com.example.firebase

import android.content.Context
import com.example.R
import com.google.firebase.Firebase
import com.google.firebase.FirebaseApp
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.DocumentSnapshot
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.FirebaseFirestore
import com.google.firebase.firestore.FirebaseFirestoreException
import com.google.firebase.firestore.Query
import com.google.firebase.firestore.snapshots
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.tasks.await
import java.util.UUID

class CloudSyncRepository(
  private val db: FirebaseFirestore?,
  private val auth: FirebaseAuth?,
) {
  constructor(context: Context) : this(
    db = if (FirebaseApp.getApps(context).isNotEmpty()) {
      runCatching {
        FirebaseFirestore.getInstance(
          context.applicationContext.getString(R.string.firestore_database_id)
        )
      }.getOrNull()
    } else null,
    auth = if (FirebaseApp.getApps(context).isNotEmpty()) {
      runCatching { Firebase.auth }.getOrNull()
    } else null,
  )

  private fun requireDb(): FirebaseFirestore =
    db ?: throw IllegalStateException("Firestore unavailable: Firebase is not configured in this build.")

  private fun requireUserId(): String =
    auth?.currentUser?.uid
      ?: throw IllegalStateException("User must be signed in with Google before accessing Firestore.")

  fun observeOperations(userId: String): Flow<List<OperationLog>> {
    val firestore = db ?: return flowOf(emptyList())
    val firebaseAuth = auth ?: return flowOf(emptyList())
    return flow {
      val uid = requireUserId()
      check(uid == userId) { "Signed-in user mismatch." }
      val path = "users/$uid/operations"
      emitAll(
        firestore.collection("users").document(uid).collection("operations")
          .orderBy("createdAt", Query.Direction.DESCENDING)
          .limit(50)
          .snapshots()
          .map { snapshot ->
            snapshot.toObjects(OperationLog::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
          }
          .catch { error ->
            val firestoreError = generateSequence(error) { it.cause }
              .filterIsInstance<FirebaseFirestoreException>()
              .firstOrNull()
            if (firestoreError == null && error is CancellationException) throw error
            val exceptionToLog = firestoreError ?: (error as? Exception)
            if (exceptionToLog != null && firebaseAuth.currentUser?.uid == uid) {
              handleFirestoreError(exceptionToLog, OperationType.LIST, path)
            }
            throw error
          }
      )
    }
  }

  fun observeReports(userId: String): Flow<List<SecurityReport>> {
    val firestore = db ?: return flowOf(emptyList())
    val firebaseAuth = auth ?: return flowOf(emptyList())
    return flow {
      val uid = requireUserId()
      check(uid == userId) { "Signed-in user mismatch." }
      val path = "users/$uid/reports"
      emitAll(
        firestore.collection("users").document(uid).collection("reports")
          .orderBy("createdAt", Query.Direction.DESCENDING)
          .limit(30)
          .snapshots()
          .map { snapshot ->
            snapshot.toObjects(SecurityReport::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
          }
          .catch { error ->
            val firestoreError = generateSequence(error) { it.cause }
              .filterIsInstance<FirebaseFirestoreException>()
              .firstOrNull()
            if (firestoreError == null && error is CancellationException) throw error
            val exceptionToLog = firestoreError ?: (error as? Exception)
            if (exceptionToLog != null && firebaseAuth.currentUser?.uid == uid) {
              handleFirestoreError(exceptionToLog, OperationType.LIST, path)
            }
            throw error
          }
      )
    }
  }

  suspend fun createOperation(
    toolType: String,
    target: String,
    summary: String,
    status: String = "RUNNING",
    findingsCount: Long = 0L,
    severity: String = "INFO",
  ): Result<String> {
    if (db == null || auth == null) {
      return Result.failure(IllegalStateException("Cloud sync unavailable in offline build."))
    }
    val docId = "op_${UUID.randomUUID().toString().replace("-", "").take(20)}"
    var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/operations/$docId"
    return try {
      val firestore = requireDb()
      val uid = requireUserId()
      val cleanTarget = target.trim().ifBlank { "local" }.take(256)
      val cleanSummary = summary.trim().take(2000)
      val cleanCount = findingsCount.coerceIn(0L, 100_000L)
      val docRef = firestore.collection("users").document(uid).collection("operations").document(docId)
      docPath = docRef.path
      val payload = mapOf(
        "userId" to uid,
        "toolType" to toolType,
        "target" to cleanTarget,
        "status" to status,
        "summary" to cleanSummary,
        "findingsCount" to cleanCount,
        "severity" to severity,
        "createdAt" to FieldValue.serverTimestamp(),
        "updatedAt" to FieldValue.serverTimestamp(),
      )
      docRef.set(payload).await()
      Result.success(docId)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.CREATE, docPath)
      Result.failure(e)
    }
  }

  suspend fun completeOperation(
    operationId: String,
    status: String,
    summary: String,
    findingsCount: Long,
    severity: String,
  ): Result<Unit> {
    if (db == null || auth == null) {
      return Result.failure(IllegalStateException("Cloud sync unavailable in offline build."))
    }
    var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/operations/$operationId"
    return try {
      val firestore = requireDb()
      val uid = requireUserId()
      require(operationId.isNotBlank()) { "Operation ID must not be blank." }
      val docRef = firestore.collection("users").document(uid).collection("operations").document(operationId)
      docPath = docRef.path
      docRef.update(
        mapOf(
          "status" to status,
          "summary" to summary.trim().take(2000),
          "findingsCount" to findingsCount.coerceIn(0L, 100_000L),
          "severity" to severity,
          "updatedAt" to FieldValue.serverTimestamp(),
        )
      ).await()
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.UPDATE, docPath)
      Result.failure(e)
    }
  }

  suspend fun deleteOperation(operationId: String): Result<Unit> {
    if (db == null || auth == null) {
      return Result.failure(IllegalStateException("Cloud sync unavailable in offline build."))
    }
    var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/operations/$operationId"
    return try {
      val firestore = requireDb()
      val uid = requireUserId()
      val docRef = firestore.collection("users").document(uid).collection("operations").document(operationId)
      docPath = docRef.path
      docRef.delete().await()
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.DELETE, docPath)
      Result.failure(e)
    }
  }

  suspend fun saveReport(
    title: String,
    toolType: String,
    target: String,
    riskScore: Long,
    content: String,
  ): Result<String> {
    if (db == null || auth == null) {
      return Result.failure(IllegalStateException("Cloud sync unavailable in offline build."))
    }
    val docId = "rep_${UUID.randomUUID().toString().replace("-", "").take(20)}"
    var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/reports/$docId"
    return try {
      val firestore = requireDb()
      val uid = requireUserId()
      val docRef = firestore.collection("users").document(uid).collection("reports").document(docId)
      docPath = docRef.path
      val payload = mapOf(
        "userId" to uid,
        "title" to title.trim().ifBlank { "Security Report" }.take(140),
        "toolType" to toolType.trim().ifBlank { "GENERAL" }.take(40),
        "target" to target.trim().ifBlank { "local" }.take(256),
        "riskScore" to riskScore.coerceIn(0L, 100L),
        "content" to content.trim().ifBlank { "No content" }.take(20_000),
        "createdAt" to FieldValue.serverTimestamp(),
        "updatedAt" to FieldValue.serverTimestamp(),
      )
      docRef.set(payload).await()
      Result.success(docId)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.CREATE, docPath)
      Result.failure(e)
    }
  }

  suspend fun deleteReport(reportId: String): Result<Unit> {
    if (db == null || auth == null) {
      return Result.failure(IllegalStateException("Cloud sync unavailable in offline build."))
    }
    var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/reports/$reportId"
    return try {
      val firestore = requireDb()
      val uid = requireUserId()
      val docRef = firestore.collection("users").document(uid).collection("reports").document(reportId)
      docPath = docRef.path
      docRef.delete().await()
      Result.success(Unit)
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.DELETE, docPath)
      Result.failure(e)
    }
  }
}
