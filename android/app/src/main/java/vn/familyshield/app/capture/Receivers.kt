package vn.familyshield.app.capture

import android.app.Notification
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import kotlinx.coroutines.*
import vn.familyshield.app.shield
import java.security.MessageDigest

class SmsReceiver : BroadcastReceiver() {
 override fun onReceive(context: Context, intent: Intent) {
  if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
  val pending = goAsync()
  CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
   try {
    Telephony.Sms.Intents.getMessagesFromIntent(intent).groupBy { it.originatingAddress.orEmpty() }.forEach { (sender, parts) ->
     context.shield.repository.ingest("sms", sender, parts.joinToString("") { it.messageBody.orEmpty() })
    }
   } finally { pending.finish() }
  }
 }
}
class ChatNotificationListener : NotificationListenerService() {
 private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
 private val recent = mutableMapOf<String, Long>()
 override fun onNotificationPosted(sbn: StatusBarNotification) {
  val source = when (sbn.packageName) { "com.zing.zalo" -> "zalo"; "com.facebook.orca" -> "messenger"; else -> return }
  if (sbn.notification.flags and Notification.FLAG_GROUP_SUMMARY != 0) return
  val extras = sbn.notification.extras
  val sender = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
  val text = (extras.getCharSequence(Notification.EXTRA_BIG_TEXT) ?: extras.getCharSequence(Notification.EXTRA_TEXT))?.toString().orEmpty()
  if (text.isBlank()) return
  val hash = MessageDigest.getInstance("SHA-256").digest("$source\u0000$sender\u0000$text".toByteArray()).joinToString("") { "%02x".format(it) }
  val now = android.os.SystemClock.elapsedRealtime()
  synchronized(recent) {
   recent.entries.removeAll { now - it.value > 120_000 }
   if (recent.containsKey(hash)) return
   recent[hash] = now
  }
  scope.launch { shield.repository.ingest(source, sender, text) }
 }
 override fun onDestroy() { scope.cancel(); super.onDestroy() }
}
