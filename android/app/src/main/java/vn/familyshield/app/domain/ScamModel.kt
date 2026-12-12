package vn.familyshield.app.domain

import kotlinx.serialization.json.*
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.Normalizer
import java.util.Locale
import kotlin.math.exp
import kotlin.math.sqrt

/** Immutable model; loading from bytes keeps inference and vector tests independent of Android. */
class ScamModel private constructor(private val weights: FloatArray, private val bias: Double, val threshold: Double) {
 fun probability(text: String): Double {
  val indices = featureIndices(text)
  if (indices.isEmpty()) return 0.0
  val z = bias + indices.sumOf { weights[it].toDouble() } / sqrt(indices.size.toDouble())
  return 1.0 / (1.0 + exp(-z))
 }
 companion object {
  const val DIM = 1 shl 18
  const val VERSION = 1
  // Python re's word boundaries include Unicode letters/numbers, but not marks.
  private const val WORD = "[\\p{L}\\p{N}_]"
  private const val SPACE = "[\\p{Z}\\u0009-\\u000d\\u001c-\\u001f\\u0085]"
  private val urlPattern = Regex("(?:https?://|www\\.)[^${SPACE.substring(1, SPACE.length-1)}]+|(?<!$WORD)[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.(?:com|vn|net|org|info|top|xyz|vip|click|icu|online|site|shop|link|me|io|cc|co)(?!$WORD)[^${SPACE.substring(1, SPACE.length-1)}]*")
  private val money = Regex("\\p{Nd}+(?:[.,]\\p{Nd}+)?$SPACE*(?:trieu|tr|k|nghin|ngan|dong|vnd|d|ty)(?!$WORD)")
  private val token = Regex("\\[[a-z_]+\\]|[a-z0-9]+")
  fun normalize(text: String): String {
   val decomposed = Normalizer.normalize(text.lowercase(Locale.ROOT).replace('\u0111', 'd'), Normalizer.Form.NFD)
   val s = StringBuilder()
   decomposed.codePoints().forEach { if (Character.getType(it) != Character.NON_SPACING_MARK.toInt()) s.appendCodePoint(it) }
   return money.replace(urlPattern.replace(s.toString()) { " [link] ${it.value} " }, " [money] ")
    .replace(Regex("\\p{Nd}+"), "0").replace(Regex("$SPACE+"), " ").trim(' ')
  }
  fun featureIndices(text: String): List<Int> {
   val tokens = token.findAll(normalize(text)).map { it.value }.toList()
   val indices = mutableSetOf<Int>()
   fun add(feature: String) {
    var hash = 0x811c9dc5L
    for (byte in feature.toByteArray(Charsets.UTF_8)) hash = ((hash xor (byte.toLong() and 255)) * 0x01000193L) and 0xffffffffL
    indices += (hash % DIM).toInt()
   }
   tokens.forEach { add("w:$it") }
   tokens.zipWithNext { a, b -> add("b:$a $b") }
   for (t in tokens) if (!t.startsWith("[")) {
    val padded = "<$t>"
    for (n in 3..5) for (i in 0..padded.length-n) add("c:" + padded.substring(i, i+n))
   }
   return indices.sorted()
  }
  fun load(raw: ByteArray, metadata: String): ScamModel {
   val meta = Json.parseToJsonElement(metadata).jsonObject
   require(meta["featurizer_version"]?.jsonPrimitive?.int == VERSION) { "Unsupported scam model featurizer_version; expected $VERSION" }
   require(meta["dim"]?.jsonPrimitive?.int == DIM) { "Invalid scam model dim; expected $DIM" }
   require(raw.size == DIM * 4) { "Invalid scam model binary size; expected ${DIM * 4} bytes" }
   val buffer = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
   return ScamModel(FloatArray(DIM) { buffer.float }, meta.getValue("bias").jsonPrimitive.double, meta.getValue("threshold").jsonPrimitive.double)
  }
 }
}
