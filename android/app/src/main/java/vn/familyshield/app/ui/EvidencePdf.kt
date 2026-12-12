package vn.familyshield.app.ui

import android.content.Context
import android.content.Intent
import android.graphics.Paint
import android.graphics.pdf.PdfDocument
import androidx.core.content.FileProvider
import vn.familyshield.app.R
import vn.familyshield.app.shield
import vn.familyshield.app.data.Message
import java.io.File
import java.security.MessageDigest
import java.time.Instant

// PdfDocument has close() but does not implement Closeable.
private inline fun <R> PdfDocument.use(block: (PdfDocument) -> R): R = try { block(this) } finally { close() }

object EvidencePdf {
 fun create(context: Context, messages: List<Message>): File {
  val directory = File(context.filesDir, "evidence").apply { mkdirs() }
  val file = File(directory, "evidence-${System.currentTimeMillis()}.pdf.enc")
  PdfDocument().use { document ->
   val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 14f; typeface = android.graphics.Typeface.create("sans-serif", 0) }
   var page: PdfDocument.Page? = null
   var y = 48f; var number = 0
   fun newPage() {
    page?.let(document::finishPage)
    page = document.startPage(PdfDocument.PageInfo.Builder(595,842,++number).create()); y = 48f
   }
   fun line(text: String) {
    var remaining = text
    if (remaining.isEmpty()) { y += 20; return }
    while (remaining.isNotEmpty()) {
     if (page == null || y > 795) newPage()
     val count = paint.breakText(remaining, true, 499f, null).coerceAtLeast(1)
     page!!.canvas.drawText(remaining.take(count), 48f, y, paint); y += 20f; remaining = remaining.drop(count)
    }
   }
   line(context.getString(R.string.evidence_title))
   line(context.getString(R.string.hash_note))
   messages.forEach { message ->
    val canonical = "${message.id}\n${message.source}\n${message.sender}\n${message.receivedAt}\n${message.textMasked}\n${message.verdictJson.orEmpty()}"
    val hash = MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    listOf(message.id, message.source, message.sender, message.receivedAt.toString(), Instant.ofEpochMilli(message.receivedAt).toString(), message.level, message.scenarioVi,
     message.textMasked, message.verdictJson.orEmpty(), "SHA-256: $hash", "").forEach { it.split('\n').forEach(::line) }
   }
   page?.let(document::finishPage)
   val bytes = java.io.ByteArrayOutputStream().also(document::writeTo).toByteArray()
   file.writeBytes(context.shield.vault.seal(bytes))
   bytes.fill(0)
  }
  return file
 }
 fun share(context: Context, file: File) {
  val export = File(context.cacheDir, "evidence").apply { mkdirs() }
  val pdf = File(export, file.name.removeSuffix(".enc"))
  pdf.writeBytes(context.shield.vault.unseal(file.readBytes()))
  androidx.work.WorkManager.getInstance(context).enqueue(
   androidx.work.OneTimeWorkRequestBuilder<vn.familyshield.app.work.EvidenceCleanupWorker>()
    .setInitialDelay(10, java.util.concurrent.TimeUnit.MINUTES).build())
  val uri = FileProvider.getUriForFile(context, "${context.packageName}.evidence", pdf)
  context.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("application/pdf").putExtra(Intent.EXTRA_STREAM, uri)
   .apply { clipData = android.content.ClipData.newRawUri("evidence", uri); addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION) }, context.getString(R.string.share_evidence)))
 }
}
