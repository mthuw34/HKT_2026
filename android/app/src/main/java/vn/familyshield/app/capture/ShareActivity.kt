package vn.familyshield.app.capture

import android.content.Intent
import android.graphics.*
import android.os.Bundle
import androidx.activity.ComponentActivity
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import kotlinx.coroutines.*
import kotlinx.coroutines.tasks.await
import vn.familyshield.app.shield
import vn.familyshield.app.ui.MainActivity
import java.io.ByteArrayOutputStream

class ShareActivity : ComponentActivity() {
 override fun onCreate(savedInstanceState: Bundle?) {
  super.onCreate(savedInstanceState)
  // Route every exported share through the same biometric, consent and login gate.
  val forward = Intent(this, MainActivity::class.java).setAction(Intent.ACTION_SEND).setType(intent.type)
   .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
  forward.putExtra(Intent.EXTRA_TEXT, intent.getCharSequenceExtra(Intent.EXTRA_TEXT))
  @Suppress("DEPRECATION") val uri = intent.getParcelableExtra<android.net.Uri>(Intent.EXTRA_STREAM)
  if (uri != null) {
   forward.putExtra(Intent.EXTRA_STREAM, uri)
   forward.clipData = android.content.ClipData.newRawUri("shared", uri)
  }
  startActivity(forward); finish()
 }
}
object SharedInput {
 suspend fun consume(activity: MainActivity, intent: Intent): Boolean = withContext(Dispatchers.IO) {
  if (intent.action != Intent.ACTION_SEND) return@withContext false
  val source = if (intent.type?.startsWith("image/") == true) "shared_image" else "shared_text"
  if (!activity.shield.vault.enabled(source)) return@withContext false
  if (source == "shared_text") {
   val text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()?.take(100_000).orEmpty()
   if (text.isBlank()) return@withContext false
   activity.shield.repository.ingest(source, "", text)
  } else {
   @Suppress("DEPRECATION") val uri = intent.getParcelableExtra<android.net.Uri>(Intent.EXTRA_STREAM) ?: return@withContext false
   require(uri.scheme == "content")
   val decoder = ImageDecoder.createSource(activity.contentResolver, uri)
   val bitmap = ImageDecoder.decodeBitmap(decoder) { dec, info, _ ->
    val scale = (1600.0 / maxOf(info.size.width, info.size.height)).coerceAtMost(1.0)
    dec.setTargetSize((info.size.width * scale).toInt().coerceAtLeast(1), (info.size.height * scale).toInt().coerceAtLeast(1))
    dec.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
    dec.isMutableRequired = true
   }
   val recognizer = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)
   try {
    val recognized = recognizer.process(InputImage.fromBitmap(bitmap, 0)).await()
    val text = recognized.text
    // Never transmit source pixels: OCR can miss entire sensitive regions.
    // Render only the masked OCR transcript onto a fresh bitmap.
    val safe = vn.familyshield.app.domain.PiiMasker().mask(text)
    val sanitized = Bitmap.createBitmap(1200, 1600, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(sanitized).apply { drawColor(Color.WHITE) }
    val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.BLACK; textSize = 26f }
    var y = 40f
    safe.split('\n').forEach { line ->
     var rest = line
     while (rest.isNotEmpty() && y < 1560) {
      val count = paint.breakText(rest, true, 1120f, null).coerceAtLeast(1)
      canvas.drawText(rest.take(count), 40f, y, paint); rest = rest.drop(count); y += 34f
     }
     y += 12f
    }
    val output = ByteArrayOutputStream()
    var quality = 90
    do { output.reset(); sanitized.compress(Bitmap.CompressFormat.JPEG, quality, output); quality -= 10 }
    while (output.size() > 4 * 1024 * 1024 && quality >= 30)
    require(output.size() <= 4 * 1024 * 1024)
    try { activity.shield.repository.ingest(source, "", safe, output.toByteArray()) } finally { sanitized.recycle() }
   } finally { recognizer.close(); bitmap.recycle() }
  }
  true
 }
}
