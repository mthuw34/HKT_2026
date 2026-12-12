package vn.familyshield.app.domain

import java.text.Normalizer
import vn.familyshield.app.data.ContactSignals

fun normalize(text: String): String = Normalizer.normalize(text.lowercase(java.util.Locale.ROOT), Normalizer.Form.NFD)
 .replace(Regex("\\p{M}+"), "").replace('đ', 'd')

class PiiMasker {
 fun mask(text: String): String {
  var result = text
  val marker = "(?:otp|m[ãa]|mật\\s*khẩu|mat\\s*khau|password|passcode|code|verification\\s*code|security\\s*code|pin)"
  val code = "(?:[0-9][ -]?){3,7}[0-9]"
  result = result.replace(Regex("(?iu)(\\b$marker\\b[^0-9\\r\\n.!?]{0,35}?)($code)(?![ -]?[0-9])"), "$1[OTP]")
  result = result.replace(Regex("(?iu)(?<![0-9])($code)([^0-9\\r\\n.!?]{0,20}\\b$marker\\b)"), "[OTP]$2")
  result = result.replace(Regex("(?i)((?:mật\\s*khẩu|mat\\s*khau|password|passcode)\\s*[:=]?\\s*(?:(?:là|la|is)\\s+)?)[^\\s,;]+"), "$1[MAT_KHAU]")
  result = result.replace(Regex("(?<!\\d)(?:\\d[ -]?){12,18}\\d(?![ -]?\\d)"), "[SO_THE]")
  return result.replace(Regex("(?<!\\d)(?:\\d[ -]?){11}\\d(?![ -]?\\d)"), "[CCCD]")
 }
}
class LocalPrefilter {
 private val risk = listOf("chuyen khoan", "muon tien", "otp", "khoa tai khoan", "cong an", "trung thuong", "vneid", "gui ma", "mat khau")
 fun hasLink(text: String) = Regex("(?i)(https?://|www\\.|\\b[a-z0-9-]+\\.[a-z]{2,24}\\b)").containsMatchIn(text)
 fun hasMoneyOrCode(text: String): Boolean {
  val n = normalize(text)
  return Regex("\\b(stk|so tai khoan|chuyen khoan|muon tien|otp|gui ma|ma xac nhan)\\b|\\d[\\d., ]*\\s*(trieu|tr|nghin|ngan|vnd|dong|k)\\b").containsMatchIn(n) || text.contains("₫")
 }
 fun shouldSend(text: String, inContacts: Boolean, signals: ContactSignals = ContactSignals()): Boolean =
  if (inContacts) hasRisk(text) || signals.style_deviation > 0.6 || signals.account_name_mismatch ||
   (signals.unusual_hour && signals.refuses_call)
  else true // Unknown senders must be checked, even without a known phrase.
 fun hasRisk(text: String) = hasLink(text) || hasMoneyOrCode(text) || risk.any { normalize(text).contains(it) }
}
@kotlinx.serialization.Serializable
data class StyleProfile(
 val count: Int = 0, val accentedRatio: Double = 0.0, val averageLength: Double = 0.0,
 val hours: List<Int> = List(24) { 0 }, val addressWords: Map<String, Int> = emptyMap()
)
class ContactStyleProfiler {
 private val pronouns = listOf("anh", "chi", "em", "con", "me", "bo", "chau", "bac", "toi", "minh", "ban")
 private fun accentRatio(text: String): Double {
  val letters = text.filter { it.isLetter() }
  return if (letters.isEmpty()) 0.0 else letters.count { normalize(it.toString()) != it.lowercase() }.toDouble() / letters.length
 }
 private fun words(text: String) = normalize(text).split(Regex("\\W+")).filter { it in pronouns }.toSet()
 fun update(profile: StyleProfile, text: String, hour: Int): StyleProfile {
  require(hour in 0..23)
  val n = profile.count + 1
  return StyleProfile(n, (profile.accentedRatio * profile.count + accentRatio(text)) / n,
   (profile.averageLength * profile.count + text.length) / n,
   profile.hours.mapIndexed { index, value -> value + if (index == hour) 1 else 0 },
   profile.addressWords.toMutableMap().apply { words(text).forEach { this[it] = (this[it] ?: 0) + 1 } })
 }
 fun signals(profile: StyleProfile, text: String, hour: Int, contactName: String): ContactSignals {
  require(hour in 0..23)
  val n = normalize(text)
  val owner = Regex("(?:ten chu (?:tai khoan|tk)|ten (?:tai khoan|tk|nguoi nhan)|chu (?:tai khoan|tk)|nguoi thu huong)\\s*[:=-]?\\s*([a-z ]+)").find(n)?.groupValues?.get(1)?.trim()
  val mismatch = owner != null && !owner.contains(normalize(contactName).trim()) && !normalize(contactName).trim().contains(owner)
  val mature = profile.count >= 5
  val unusual = mature && (-1..1).sumOf { profile.hours[(hour + it + 24) % 24] } == 0
  val accent = (kotlin.math.abs(accentRatio(text) - profile.accentedRatio) * 6).coerceAtMost(1.0)
  val length = (kotlin.math.abs(text.length - profile.averageLength) / profile.averageLength.coerceAtLeast(20.0)).coerceAtMost(1.0)
  val address = if (words(text).isNotEmpty() && words(text).none { it in profile.addressWords }) 1.0 else 0.0
  val deviation = if (mature) (0.45 * accent + 0.35 * length + 0.2 * address).coerceIn(0.0, 1.0) else 0.0
  return ContactSignals(deviation, unusual, mismatch, listOf("khong nghe may duoc", "dang hop", "khong goi duoc", "hong mic").any(n::contains))
 }
}
