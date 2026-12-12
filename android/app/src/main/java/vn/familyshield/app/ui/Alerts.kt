package vn.familyshield.app.ui

import android.Manifest
import android.app.*
import android.content.*
import android.content.pm.PackageManager
import android.os.Build
import android.speech.tts.TextToSpeech
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import vn.familyshield.app.R
import vn.familyshield.app.data.Message
import vn.familyshield.app.shield
import java.util.Locale

class Alerts(private val context: Context) {
 fun show(message: Message) {
  val title = context.getString(R.string.red_label, message.scenarioVi)
  val manager = context.getSystemService(NotificationManager::class.java)
  manager.createNotificationChannel(NotificationChannel("red", context.getString(R.string.alert_channel), NotificationManager.IMPORTANCE_HIGH).apply { lockscreenVisibility = Notification.VISIBILITY_PRIVATE })
  val open = PendingIntent.getActivity(context, message.id.hashCode(), Intent(context, MainActivity::class.java).putExtra("message_id", message.id), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
  if (Build.VERSION.SDK_INT < 33 || ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) {
   manager.notify(message.id.hashCode(), NotificationCompat.Builder(context, "red").setSmallIcon(android.R.drawable.ic_dialog_alert)
    .setContentTitle(title).setContentText(context.getString(R.string.open_warning))
    .setStyle(NotificationCompat.DecoratedCustomViewStyle())
    .setCustomHeadsUpContentView(android.widget.RemoteViews(context.packageName, R.layout.notification_warning).apply { setTextViewText(R.id.warning_text, title) })
    .setCustomBigContentView(android.widget.RemoteViews(context.packageName, R.layout.notification_warning).apply { setTextViewText(R.id.warning_text, title) })
    .setPriority(NotificationCompat.PRIORITY_HIGH).setVisibility(NotificationCompat.VISIBILITY_PRIVATE).setContentIntent(open).setAutoCancel(true).build())
  }
  if (context.shield.vault.speech) Speaker.speak(context, title)
 }
}
object Speaker {
 private var engine: TextToSpeech? = null
 @Synchronized fun stop() { engine?.stop(); engine?.shutdown(); engine = null }
 @Synchronized fun speak(context: Context, text: String) {
  stop()
  engine = TextToSpeech(context.applicationContext) { status ->
   val tts = engine ?: return@TextToSpeech
   if (status == TextToSpeech.SUCCESS && tts.setLanguage(Locale.forLanguageTag("vi-VN")) >= TextToSpeech.LANG_AVAILABLE) {
    tts.setOnUtteranceProgressListener(object : android.speech.tts.UtteranceProgressListener() {
     override fun onStart(id: String?) {}
     override fun onDone(id: String?) { stop() }
     @Deprecated("Platform callback") override fun onError(id: String?) { stop() }
    })
    tts.setSpeechRate(0.85f); tts.speak(text, TextToSpeech.QUEUE_FLUSH, null, "warning")
   } else stop()
  }
 }
}
