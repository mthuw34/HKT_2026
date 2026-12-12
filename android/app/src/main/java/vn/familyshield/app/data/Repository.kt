package vn.familyshield.app.data

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.provider.ContactsContract
import androidx.core.content.ContextCompat
import androidx.work.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import vn.familyshield.app.R
import vn.familyshield.app.domain.*
import vn.familyshield.app.work.AnalyzeWorker
import java.time.Instant
import java.time.ZoneId
import java.util.UUID

class Repository(private val context: Context, val store: Store, private val vault: Vault) {
 val gate = Mutex()
 // Images never enter Room, WorkManager Data, disk caches or logs.
 val images = java.util.concurrent.ConcurrentHashMap<String, ByteArray>()
 private val masker = PiiMasker()
 private val filter = LocalPrefilter()
 private val profiler = ContactStyleProfiler()
 data class Contact(val name: String, val phone: String)
 fun contact(sender: String): Contact? {
  if (ContextCompat.checkSelfPermission(context, Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) return null
  return try {
   val numeric = sender.matches(Regex("[+0-9 ()-]+"))
   val uri = if (numeric) android.net.Uri.withAppendedPath(ContactsContract.PhoneLookup.CONTENT_FILTER_URI, android.net.Uri.encode(sender)) else ContactsContract.CommonDataKinds.Phone.CONTENT_URI
   val projection = if (numeric) arrayOf(ContactsContract.PhoneLookup.DISPLAY_NAME, ContactsContract.PhoneLookup.NUMBER) else arrayOf(ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME, ContactsContract.CommonDataKinds.Phone.NUMBER)
   context.contentResolver.query(uri, projection, if (numeric) null else "${ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME} = ?", if (numeric) null else arrayOf(sender), null)?.use { cursor ->
    if (cursor.moveToFirst()) Contact(cursor.getString(0), cursor.getString(1)) else null
   }
  } catch (_: SecurityException) { null }
 }
 suspend fun ingest(source: String, sender: String, raw: String, image: ByteArray? = null): String? = gate.withLock {
  if (vault.consent == 0L || !vault.enabled(source)) return@withLock null
  val now = System.currentTimeMillis()
  val contact = contact(sender)
  val key = contact?.phone
  val old = key?.let { store.profile(it) }
  val profile = old?.let { WireJson.decodeFromString<StyleProfile>(it.profileJson) } ?: StyleProfile()
  val hour = Instant.ofEpochMilli(now).atZone(ZoneId.systemDefault()).hour
  val signals = if (contact != null) profiler.signals(profile, raw, hour, contact.name) else ContactSignals()
  val send = image != null || filter.shouldSend(raw, contact != null, signals)
  // Do not teach the baseline using suspicious messages (profile poisoning).
  if (contact != null && !filter.hasRisk(raw) && signals.style_deviation <= 0.6) {
   store.putProfile(ContactProfile(key!!, WireJson.encodeToString(profiler.update(profile, raw, hour)), now))
  }
  val id = UUID.randomUUID().toString()
  val masked = masker.mask(raw)
  val safeSender = masker.mask(sender)
  val type = when { sender.isBlank() -> "unknown"; sender.matches(Regex("[+0-9 ()-]+")) -> "phone"; source == "sms" -> "brandname"; else -> "display_name" }
  val request = AnalyzeRequest(id, source, safeSender, type, contact != null, masked, contact_signals = signals, received_at = Instant.ofEpochMilli(now).toString())
  if (image != null) {
   if (images.size >= 6) images.keys.firstOrNull()?.let(images::remove)
   images[id] = image
  }
  store.put(Message(id, source, safeSender, contact != null, masked, now, if (send) "YELLOW" else "GREEN",
   if (send) context.getString(R.string.offline_warning) else "", requestJson = WireJson.encodeToString(request), pending = send, contactPhone = contact?.phone))
  if (send) schedule()
  id
 }
 fun schedule() {
  WorkManager.getInstance(context).enqueueUniqueWork("analysis", ExistingWorkPolicy.APPEND_OR_REPLACE,
   OneTimeWorkRequestBuilder<AnalyzeWorker>().setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
    .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, java.util.concurrent.TimeUnit.SECONDS).build())
 }
 suspend fun erase(withdraw: Boolean) = gate.withLock {
  WorkManager.getInstance(context).cancelUniqueWork("analysis")
  images.clear(); store.clearMessages(); store.clearProfiles()
  context.filesDir.resolve("evidence").deleteRecursively()
  context.cacheDir.resolve("evidence").deleteRecursively()
  if (withdraw) vault.forgetUser()
 }
}
