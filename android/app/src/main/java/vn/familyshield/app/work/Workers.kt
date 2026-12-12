package vn.familyshield.app.work

import android.content.Context
import android.util.Base64
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import retrofit2.HttpException
import vn.familyshield.app.R
import vn.familyshield.app.shield
import vn.familyshield.app.data.*
import vn.familyshield.app.ui.Alerts

class AnalyzeWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
 override suspend fun doWork(): Result {
  val app = applicationContext.shield
  if (app.vault.consent == 0L || app.vault.access == null) return Result.success()
  val repo = app.repository
  var retry = false
  for (message in repo.store.pending()) {
   if (isStopped) return Result.retry()
   if (!app.vault.enabled(message.source)) continue
   val request = WireJson.decodeFromString<AnalyzeRequest>(message.requestJson)
   val bytes = repo.images[message.id]
   if (message.source == "shared_image" && bytes == null) {
    repo.gate.withLock { repo.store.get(message.id)?.let { repo.store.put(it.copy(pending = false, scenarioVi = applicationContext.getString(R.string.image_retry))) } }
    continue
   }
   try {
    // Hold the gate across the request so erase/withdraw cannot race a late response.
    repo.gate.withLock {
     if (app.vault.consent == 0L || repo.store.get(message.id) == null) return@withLock
     val verdict = app.network.api.analyze(request.copy(image_base64 = bytes?.let { Base64.encodeToString(it, Base64.NO_WRAP) }))
     require(verdict.event_id == message.id)
     val updated = message.copy(level = verdict.level.name, scenarioVi = verdict.scenario_vi.orEmpty(), verdictJson = WireJson.encodeToString(verdict), pending = false)
     repo.store.put(updated); repo.images.remove(message.id)
     if (verdict.level == Level.RED) Alerts(applicationContext).show(updated)
    }
   } catch (e: CancellationException) { throw e }
   catch (e: HttpException) { retry = true; if (e.code() == 401) return Result.success() }
   catch (_: java.io.IOException) { retry = true }
   catch (_: kotlinx.serialization.SerializationException) { retry = true }
   catch (_: IllegalArgumentException) { retry = true }
  }
  return if (retry) Result.retry() else Result.success()
 }
}
class RetentionWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
 override suspend fun doWork(): Result {
  val app = applicationContext.shield
  app.repository.gate.withLock {
   val cutoff = System.currentTimeMillis() - app.vault.retention * 86_400_000L
   app.db.store().pruneMessages(cutoff); app.db.store().pruneProfiles(cutoff)
   app.filesDir.resolve("evidence").listFiles()?.filter { it.lastModified() < cutoff }?.forEach { it.delete() }
   val live = app.db.store().pending().map { it.id }.toSet()
   app.repository.images.keys.retainAll(live)
  }
  return Result.success()
 }
}

class EvidenceCleanupWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
 override suspend fun doWork(): Result {
  applicationContext.cacheDir.resolve("evidence").listFiles()?.filter { it.lastModified() < System.currentTimeMillis() - 9 * 60_000L }?.forEach { it.delete() }
  return Result.success()
 }
}
