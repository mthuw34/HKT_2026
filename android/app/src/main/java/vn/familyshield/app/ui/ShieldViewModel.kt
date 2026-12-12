package vn.familyshield.app.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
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
