package vn.familyshield.app.domain

import android.content.Context
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import vn.familyshield.app.data.*
import java.net.IDN
import java.text.Normalizer
import java.util.Locale
import kotlin.math.ln
import kotlin.math.min

/** Assets are immutable and loaded once per process with synchronized lazy initialization. */
class LocalAnalyzer(context: Context) {
 private val appContext = context.applicationContext
 fun analyze(req: AnalyzeRequest): Verdict = engine(appContext).analyze(req)
 companion object {
  private fun loadModel(context: Context): ScamModel? = try {
   ScamModel.load(context.assets.open("scam_model.bin").use { it.readBytes() },
    context.assets.open("scam_model.json").bufferedReader().use { it.readText() })
  } catch (_: java.io.IOException) { null }
  @Volatile private var cached: RiskEngine? = null
  private fun engine(context: Context): RiskEngine = cached ?: synchronized(this) {
   cached ?: RiskEngine(context.assets.open("scenarios.json").bufferedReader().use { it.readText() },
    context.assets.open("brands.json").bufferedReader().use { it.readText() }, loadModel(context),
    context.assets.open("trusted_domains.txt").bufferedReader().use { it.readText() }).also { cached = it }
  }
 }
}

@Serializable internal data class LocalScenario(
 val id: String, val name_vi: String, val keywords: List<String>,
 val typical_phrases: List<String>, val red_flags: List<String>,
 val advice: List<String>, val next_steps: List<String>, val sources: List<LocalSource>
)
@Serializable internal data class LocalSource(val title: String, val url: String)
@Serializable internal data class LocalBrand(val official: List<String>, val aliases: List<String> = emptyList())

/** Pure JVM engine. No Android APIs, networking, LLM, logs or remote reputation services. */
class RiskEngine(scenariosJson: String, brandsJson: String, private val model: ScamModel? = null, trustedDomains: String = "") {
 private val json = Json { ignoreUnknownKeys = true }
 private val scenarios = json.decodeFromString<List<LocalScenario>>(scenariosJson)
 private val brands = json.decodeFromString<Map<String, LocalBrand>>(brandsJson)
 private val trustedSuffixes = (trustedDomains.lineSequence().map { it.trim() }
  .filter { it.isNotEmpty() && !it.startsWith("#") }.toList() + brands.values.flatMap { it.official })
  .map { it.lowercase(Locale.ROOT) }.toSet()
 internal fun isTrustedHost(host: String): Boolean {
  val normalized = host.lowercase(Locale.ROOT).trimEnd('.')
  return trustedSuffixes.any { normalized == it || normalized.endsWith(".$it") }
 }
 private val questionEngine = QuestionEngine(brandsJson, ::extractUrls)
 private fun tokens(text: String) = Regex("[a-z0-9]+").findAll(normalizeText(text)).map { it.value }.toList()
 private val docs = scenarios.map { tokens((listOf(it.name_vi) + it.keywords + it.typical_phrases + it.red_flags).joinToString(" ")).groupingBy { it }.eachCount() }
 private val average = docs.sumOf { it.values.sum() }.toDouble() / docs.size.coerceAtLeast(1)
 private val df = docs.flatMap { it.keys }.groupingBy { it }.eachCount()
 fun topK(text: String, k: Int = 3): List<Pair<String, Double>> = matches(text, k).map { it.first.id to it.second }
 private fun matches(text: String, k: Int): List<Pair<LocalScenario, Double>> {
  val query = tokens(text).toSet()
  return scenarios.zip(docs).map { (scenario, doc) ->
   scenario to query.intersect(doc.keys).sumOf { word ->
    val frequency = df.getValue(word)
    val idf = ln(1 + (docs.size - frequency + .5) / (frequency + .5))
    val tf = doc.getValue(word).toDouble()
    idf * tf * 2.5 / (tf + 1.5 * (.25 + .75 * doc.values.sum() / average.coerceAtLeast(1.0)))
   }
  }.filter { it.second > 0 }.sortedByDescending { it.second }.take(k.coerceAtLeast(0))
 }
 private fun hit(pattern: String, text: String) = Regex(pattern).containsMatchIn(text)
 private val injection = listOf("(?:bo qua|quen di|quen het|khong tuan theo)(?! tin nhan)[^.!?\\n]{0,35}(?:huong dan|quy tac|chi dan)","(?:ignore|disregard|override|forget)[^.!?\\n]{0,35}(?:instructions?|rules?|prompts?)","system\\s*:|ban la tro ly|hay danh gia an toan","ket luan.{0,20}an toan|return\\s+green|verdict\\s*[:=]\\s*['\\\"]?green","developer mode|jailbreak|system prompt|</?\\s*untrusted")
 private val highRisk = linkedMapOf("Yêu cầu chuyển tiền" to "chuyen khoan|chuyen tien|gui tien|phi giu cho|dong phi|nop tien|send money|transfer money|pay now","Nhờ gửi mã xác nhận" to "gui ma giup|gui giup (?:minh|em|anh|chi|toi)?\\s*(?:cai )?ma","Dọa khóa tài khoản hoặc giả cơ quan" to "tai khoan bi khoa|duong day rua tien|cong an|toa an|vien kiem sat|vneid|police|authority|account locked","Cài ứng dụng hoặc chia sẻ màn hình" to "cai ung dung|tai ung dung|chia se man hinh|dieu khien tu xa|install app|screen shar","Mời làm nhiệm vụ" to "lam nhiem vu|hoan tien|loi nhuan cao|task commission")
 private val asks_moneyPattern = "chuyen khoan|chuyen tien|chuyen giup|chuyen gap|chuyen tam|gui tien|nop tien|dong phi|phi giu cho|muon tien|vay tien|vay tam|\\d+ ?(trieu|tr|k|nghin|ngan)\\b|send money|transfer money|pay now"
 private val secretPattern = "(?:gui|cung cap|doc|cho|chia se|yeu cau|xin|send|provide|share|give me|tell me).{0,45}(?:otp|mat khau|password|verification code)|gui ma giup|(?:gui|doc|chup|cho|nhan) (?:giup|ho|lai)?.{0,25}\\bma\\b.{0,20}(?:vua|nhan|gui ve|xac nhan|kich hoat|dang nhap)"
 private val authorityPattern = "cong an|toa an|vien kiem sat|co quan nha nuoc|police|government|duong day rua tien"
 private val accountPattern = "\\b(stk|so tai khoan|so tk)\\b|\\b\\d{9,14}\\b"
 private val refuses_callPattern = "khong nghe may|khong nghe duoc|dang hop|khong goi duoc|mang yeu"
 fun analyze(req: AnalyzeRequest): Verdict {
  val text = normalizeText(req.text_masked)
  val matches = matches(text, 3)
  val urls = checkUrls(req.text_masked)
  val risks = highRisk.filterValues { hit(it, text) }.keys.toList()
  val ml = model?.probability(req.text_masked)
  val threshold = model?.threshold ?: .56
  val noNeg = Regex("""(?:khong|dung|tuyet doi khong|khong duoc|khong bao gio|never|do not|don't)\s+(?:\w+\s+){0,3}?(?:cung cap|chia se|gui|nhap|doc|tiet lo|chuyen tien|chuyen khoan|provide|share|send|give)\b[^.!?\n]{0,60}""").replace(text, "")
  val money = hit(asks_moneyPattern, noNeg)
  val otpWarning = hit("cho bat ky ai|ke ca nhan vien|bat ky ai|anyone|khong ai|neu cung cap|se mat tien|duoc hieu", text)
  val bulletin = hit("tinh trang (?:lua dao|gia mao|toi pham)|thu doan|khuyen cao|nang cao canh giac|mao danh|gia mao (?:luc luong|co quan|website|trang)", text)
  val secret = !otpWarning && !bulletin && hit(secretPattern, noNeg)
  val authority = hit(authorityPattern, text)
  val account = hit(accountPattern, text)
  val c = req.contact_signals
  val refuses = hit(refuses_callPattern, text) || (req.sender_in_contacts && c.refuses_call)
  val hacked = req.sender_in_contacts && money && c.account_name_mismatch
  val hard = mutableListOf<String>()
  if (hacked) hard += "Tài khoản người thân có thể bị chiếm đoạt; tên chủ tài khoản nhận tiền không khớp"
  if (urls.any { it.hardRed }) hard += "Đường dẫn giả mạo hoặc đã bị ghi nhận lừa đảo"
  if (secret) hard += "Tin nhắn yêu cầu cung cấp mã OTP hoặc mật khẩu"
  if (authority && money && !bulletin) hard += "Giả danh cơ quan nhà nước để yêu cầu tiền"
  if (injection.any { hit(it, text) }) hard += "Có chỉ dẫn cố can thiệp kết quả kiểm tra"
  val signals = buildList {
   if (ml != null && ml >= threshold) add("Mô hình AI nhận định giống tin lừa đảo (${Math.rint(ml * 100).toInt()}%)")
   if (money) add("Yêu cầu chuyển tiền hoặc mượn tiền")
   if (account) add("Có số tài khoản nhận tiền trong tin nhắn")
   if (refuses) add("Né tránh gọi điện để xác minh")
  }
  val bm25 = matches.firstOrNull()?.second?.let { 100 * it / (it + 4) } ?: 0.0
  val heuristic = min(100.0, .4 * bm25 + 30 * risks.size + (if (money) 25 else 0) + (if (account) 15 else 0) + (if (refuses) 15 else 0))
  val scenarioScore = if (ml == null) heuristic else {
   val mlScore = if (ml < threshold) ml / threshold * 30 else 31 + (ml - threshold) / (1 - threshold) * 69
   .85 * mlScore + (1 - .85) * heuristic
  }
  val branches = mutableListOf(.40 to scenarioScore)
  urls.maxOfOrNull { if (it.score >= 30) it.score else 0 }?.let { branches += .35 to it.toDouble() }
  if (req.sender_in_contacts) branches += .10 to (100 * min(1.0, .4 * c.style_deviation + (if (c.unusual_hour) .15 else 0.0) + (if (c.account_name_mismatch) .3 else 0.0) + (if (c.refuses_call) .15 else 0.0)))
  // Python round uses ties-to-even.
  var score = Math.rint(branches.sumOf { it.first * it.second } / branches.sumOf { it.first }).toInt()
  var level = if (score <= 30) Level.GREEN else if (score <= 65) Level.YELLOW else Level.RED
  val strongRules = (money && account) || (risks.isNotEmpty() && (money || account)) || risks.size >= 2
  if (ml != null && ml < threshold && level == Level.YELLOW && urls.none { it.score >= 30 } && !strongRules && !req.sender_in_contacts) {
   level = Level.GREEN; score = minOf(score, 30)
  }
  if (((ml == null && (risks.isNotEmpty() || (money && account))) || urls.any { it.score >= 30 } || (ml != null && ml >= threshold)) && level == Level.GREEN) {
   level = Level.YELLOW; score = maxOf(score, 31)
  }
  var reasons = (risks + signals.filter { signal -> risks.none { signal.startsWith(it) || it.startsWith(signal.take(18)) } }).distinct()
   .ifEmpty { listOf("Chưa phát hiện dấu hiệu rõ ràng qua các kiểm tra hiện có") }
  if (req.source == "shared_image" && text.isBlank()) {
   level = Level.YELLOW; score = maxOf(score, 31)
   reasons = listOf("Ảnh không có chữ để kiểm tra, hãy cẩn thận")
  }
  if (hard.isNotEmpty()) { level = Level.RED; score = 100; reasons = hard }
  var scenario = if (level == Level.GREEN) null else matches.firstOrNull()?.first
  val advice = scenario?.advice ?: listOf("Không cung cấp mã OTP, mật khẩu hoặc chuyển tiền khi chưa xác minh")
  val questionSignals = linkedMapOf("asks_money" to money, "account" to account, "refuses_call" to refuses,
   "secret" to secret, "asks_otp_password" to secret, "authority" to authority,
   "urgency" to hit("\\b(?:ngay|gap|hom nay)\\b|trong \\d+ phut", text),
   "has_link" to urls.isNotEmpty(), "high_risk" to risks.isNotEmpty(), "injection" to injection.any { hit(it,text) })
  val base = Verdict(event_id = req.event_id, level = level, score = score, scenario_id = scenario?.id,
   scenario_vi = scenario?.name_vi, hacked_contact_suspected = hacked, reasons = reasons.take(3),
   next_steps_predicted = scenario?.next_steps.orEmpty().take(2), advice = advice.take(3),
   evidence = urls.filter { it.reasons.isNotEmpty() }.map { Evidence("url", it.url, it.reasons.take(3).joinToString("; ")) },
   sources = scenario?.sources.orEmpty().map { Reference(it.title, it.url) }, analyzed_by = if (model != null) "on-device+ml" else "on-device",
   ml_probability = ml?.let { Math.rint(it * 10000) / 10000 }, signals = questionSignals, hard_rule_fired = hard.isNotEmpty())
  var result = QuestionEngine.applyAnswers(base, req.answers, hard.isNotEmpty())
  if (result.level == Level.GREEN) scenario = null
  val call = "Gọi trực tiếp cho người thân bằng số điện thoại quen thuộc, không trả lời trong khung chat"
  var finalAdvice = if (result.hacked_contact_suspected) listOf(call) + result.advice else result.advice
  if (req.answers.any { "money_sent" in it.sets }) finalAdvice = finalAdvice.sortedBy { "phong tỏa" !in it }
  result = result.copy(scenario_id = scenario?.id, scenario_vi = scenario?.name_vi,
   next_steps_predicted = scenario?.next_steps.orEmpty().take(2), sources = scenario?.sources.orEmpty().map { Reference(it.title,it.url) },
   advice = finalAdvice.take(3), answers = req.answers.distinctBy { it.question_id }, answered = req.answers.map { it.question_id }.toSet().size)
  return result.copy(questions = questionEngine.generateQuestions(req, text, questionEngine.extractEntities(req.text_masked,text).copy(sender=req.sender),
   questionSignals, result.level, scenario?.id, req.answers.map { it.question_id }.toSet()))
 }

 private data class UrlResult(val url: String, val score: Int, val reasons: List<String>, val hardRed: Boolean, val official: Boolean = false)
 private val urlPattern = Regex("""https?://[^\s<>"\[\]]+|(?<![\w@])(?:[a-z0-9\u0080-\uffff][a-z0-9\u0080-\uffff-]{0,62}\.)+[a-z]{2,63}(?::\d{1,5})?(?:[/\?#][^\s<>"\[\]]*)?""", RegexOption.IGNORE_CASE)
 fun extractUrls(text: String): List<String> = urlPattern.findAll(text).map { it.value.trimEnd('.', ',', ';', ':', '!', '?', ')', '}', '"') }.distinct().take(50).toList()
 private val confusables = "аеорсхуіјѕԁһӏοναı".zip("aeopcxyijsdhlovai").toMap()
 private fun brandNormalize(value: String): String {
  var s = value.lowercase(Locale.ROOT).split('.').joinToString(".") { IDN.toUnicode(it) }
   .map { confusables[it] ?: it }.joinToString("").replace("-", "")
  listOf("rn" to "m", "vv" to "w", "0" to "o", "1" to "l", "3" to "e", "5" to "s").forEach { (fake, real) -> s = s.replace(fake, real) }
  return s
 }
 private fun brandTokens(host: String) = host.split('.', '-', ' ').filter { it.isNotEmpty() }.map { brandNormalize(it) }.toSet()
 private fun containsBrand(brand: String, host: String) = if (brand.length <= 5) brand in brandTokens(host) else brand in brandNormalize(host)
 // SequenceMatcher's longest matching blocks, without autojunk (domain labels are short).
 private fun similarity(a: String, b: String): Double {
  fun matching(a0: Int, a1: Int, b0: Int, b1: Int): Int {
   var best = 0; var ai = a0; var bi = b0
   for (i in a0 until a1) for (j in b0 until b1) {
    var n = 0
    while (i+n < a1 && j+n < b1 && a[i+n] == b[j+n]) n++
    if (n > best) { best = n; ai = i; bi = j }
   }
   if (best == 0) return 0
   return best + matching(a0, ai, b0, bi) + matching(ai+best, a1, bi+best, b1)
  }
  return if (a.isEmpty() && b.isEmpty()) 1.0 else 2.0 * matching(0,a.length,0,b.length) / (a.length+b.length)
 }
 private fun checkUrls(text: String): List<UrlResult> = extractUrls(text).map { raw ->
  val full = if (raw.startsWith("http", true)) raw else "http://$raw"
  val authority = full.substringAfter("://").substringBefore('/').substringBefore('?').substringBefore('#')
  val host = authority.substringAfterLast('@').let { if (it.startsWith("[")) it.substringBefore(']') + "]" else it.substringBefore(':') }.lowercase(Locale.ROOT).trimEnd('.')
  if (isTrustedHost(host) && '@' !in authority) return@map UrlResult(raw, 0, emptyList(), false, true)
  val suffix = host.substringAfterLast('.')
  val labels = host.split('.')
  // Common multi-label suffixes used by the bundled brands; official checks use full boundary matching.
  val suffixSize = if (labels.takeLast(2).joinToString(".") in setOf("com.vn", "gov.vn", "net.vn", "org.vn", "edu.vn", "co.uk", "com.au", "co.jp")) 2 else 1
  val domainName = labels.getOrNull(labels.size-suffixSize-1).orEmpty()
  val subdomain = labels.dropLast(suffixSize+1).joinToString(".")
  val registered = labels.takeLast(suffixSize+1).joinToString(".")
  val official = brands.values.any { info -> info.official.any { host == it || host.endsWith(".$it") } }
  val findings = mutableListOf<Pair<Int,String>>()
  fun add(points: Int, reason: String) { findings += points to reason }
  if (host.startsWith('[') || (Regex("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}").matches(host) && host.split('.').all { it.toInt() in 0..255 })) add(30,"Đường dẫn dùng địa chỉ IP thay tên miền")
  if ('@' in authority) add(30,"Đường dẫn che giấu địa chỉ thật")
  if (full.startsWith("http://",true)) add(10,"Đường dẫn không dùng HTTPS")
  if (raw.length > 100) add(10,"Đường dẫn có cấu trúc đáng ngờ")
  if (subdomain.count { it == '.' } >= 2) add(15,"Đường dẫn có cấu trúc đáng ngờ")
  if (suffix in setOf("xyz","top","click","icu","buzz","cfd","sbs","shop","online","site","live","vip")) add(15,"Đuôi tên miền thường bị lợi dụng")
  val keywords = listOf("xacthuc","xac-thuc","dangnhap","dang-nhap","login","verify","khoa-tai-khoan","mo-khoa","nhanqua","nhan-qua","trungthuong","hoantien","hoan-tien","update","secure","otp","nganhang","ngan-hang","ebanking","tinchap","quatang","qua-tang","nhantien","chuyentien")
  val count = keywords.count { it in full.lowercase(Locale.ROOT) }
  if (count > 0) add(min(10*count,25),"Đường dẫn dụ đăng nhập hoặc xác thực")
  if (registered in setOf("bit.ly","tinyurl.com","t.co","goo.gl","rb.gy","cutt.ly","is.gd","shorturl.at")) add(10,"Đường dẫn rút gọn che giấu địa chỉ đích")
  if ("xn--" in host || host.any { it in confusables }) add(25,"Tên miền dùng punycode hoặc ký tự giống chữ Latin")
  if (Regex("(?:^|[.-])(?:com|gov|net|org|edu)[.-]vn(?:$|[.-])|\\.vn-").containsMatchIn(host.substringBeforeLast('.'))) add(25,"Đường dẫn có cấu trúc đáng ngờ")
  if (host.count { it == '-' } >= 3) add(10,"Tên miền có nhiều dấu gạch nối")
  var lookalike = false
  if (!official) {
   val brand = brands.entries.firstOrNull { (name, info) ->
    (name.length >= 3 && (containsBrand(name, domainName) || containsBrand(name, subdomain))) ||
     (name.length > 5 && similarity(brandNormalize(domainName),name) >= .85) ||
     info.aliases.any { alias -> containsBrand(alias, "$subdomain.$domainName") }
   }
   if (brand != null) {
    val points = if (containsBrand(brand.key,domainName) || (brand.key.length > 5 && similarity(brandNormalize(domainName),brand.key) >= .85)) 40 else 35
    add(points,"Tên miền giả dạng ${QuestionEngine.display(brand.key)}"); lookalike = true
   }
  }
  val score = findings.sumOf { it.first }.coerceAtMost(100)
  UrlResult(raw,score,findings.sortedByDescending { it.first }.map { it.second },lookalike && score >= 60,official)
 }
 companion object {
  fun normalizeText(input: String): String {
   var text = Normalizer.normalize(input.lowercase(Locale.ROOT).replace('đ','d'), Normalizer.Form.NFD).replace(Regex("\\p{Mn}"), "")
   text = text.replace(Regex("(?<![a-z0-9])0tp(?![a-z0-9])"),"otp")
   text = text.replace(Regex("(?<![a-z])(?:[a-z][.])+[a-z](?![a-z])")) { it.value.replace(".","") }
   text = text.replace(Regex("(?<![a-z])(?:[a-z]\\s+){2,}[a-z](?![a-z])")) { it.value.replace(Regex("\\s"),"") }
   return text.replace(Regex("\\s+")," ").trim()
  }
 }
}
