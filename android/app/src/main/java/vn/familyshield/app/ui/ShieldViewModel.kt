package vn.familyshield.app.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import vn.familyshield.app.domain.LocalAnalyzer
import vn.familyshield.app.data.*
import vn.familyshield.app.shield
import java.io.File

class ShieldViewModel(application: Application) : AndroidViewModel(application) {
 val app = application.shield
 val messages = app.db.store().observe().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())
 val busy = MutableStateFlow(false)
 val failed = MutableStateFlow(false)
 val consented = MutableStateFlow(app.vault.consent != 0L)
 val evidence = MutableStateFlow<File?>(null)
 fun task(block: suspend () -> Unit) {
  viewModelScope.launch {
   busy.value = true; failed.value = false
   try { withContext(Dispatchers.IO) { block() } }
   catch (e: CancellationException) { throw e }
   catch (_: Exception) { failed.value = true }
   finally { busy.value = false }
  }
 }
 fun answer(messageId: String, questionId: String, optionId: String) = task {
  val repo = app.repository
  repo.gate.withLock {
   if (app.vault.consent == 0L) return@withLock
   val current = repo.store.get(messageId) ?: return@withLock
   val previous = current.verdictJson?.let { WireJson.decodeFromString<Verdict>(it) } ?: return@withLock
   if (previous.answers.any { it.question_id == questionId }) return@withLock
   val question = previous.questions.firstOrNull { it.id == questionId } ?: return@withLock
   val option = question.options.firstOrNull { it.id == optionId } ?: return@withLock
   val answers = previous.answers + Answer(question.id, option.id, option.risk_delta, option.sets)
   val request = WireJson.decodeFromString<AnalyzeRequest>(current.requestJson).copy(answers = answers)
   val verdict = LocalAnalyzer(app).analyze(request).copy(previous_level = previous.level,
    answer_labels = previous.answer_labels + "${question.text} — ${option.label}")
   val updated = current.copy(level = verdict.level.name, scenarioVi = verdict.scenario_vi.orEmpty(),
    verdictJson = WireJson.encodeToString(verdict), pending = false)
   repo.store.put(updated)
   evidence.value = null
   if (verdict.level == Level.RED && previous.level != Level.RED) Alerts(app).show(updated)
  }
 }
 fun consent() { app.vault.consent = System.currentTimeMillis(); consented.value = true }
 fun erase(withdraw: Boolean) = task {
  app.repository.erase(withdraw); Speaker.stop()
  app.getSystemService(android.app.NotificationManager::class.java).cancelAll()
  evidence.value = null
  if (withdraw) consented.value = false
 }
 fun export(message: Message) = task {
  app.repository.gate.lock()
  try {
   val current = app.db.store().get(message.id) ?: return@task
   val related = when {
    current.contactPhone != null -> app.db.store().relatedContact(current.contactPhone)
    current.sender.isNotBlank() -> app.db.store().related(current.sender)
    else -> listOf(current)
   }
   evidence.value = EvidencePdf.create(app, related)
  }
  finally { app.repository.gate.unlock() }
 }
}
