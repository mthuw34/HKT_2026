package vn.familyshield.app.domain

import kotlinx.serialization.json.Json
import vn.familyshield.app.data.*
import java.util.Locale
import kotlin.math.abs

/** Stateless, deterministic port of pipeline/questions.py (no LLM). */
class QuestionEngine(brandsJson: String, private val extractUrls: (String) -> List<String>) {
 private val brands = Json { ignoreUnknownKeys = true }.decodeFromString<Map<String, LocalBrand>>(brandsJson)
 data class Brand(val name: String, val official: List<String>)
 data class Entities(val sender: String? = null, val money: String? = null,
  val account_number: String? = null, val account_holder: String? = null,
  val domains: List<String> = emptyList(), val brands: List<Brand> = emptyList(),
  val authority: String? = null, val order_code: String? = null,
  val company: String? = null, val app_name: String? = null)
 fun extractEntities(original: String, normalized: String = RiskEngine.normalizeText(original)): Entities {
  fun find(pattern: String, text: String = original) = Regex(pattern, RegexOption.IGNORE_CASE).find(text)
  val money = find("""\[MONEY\]|\d[\d.,]*\s*(?:triệu|trieu|nghìn|nghin|ngàn|ngan|tỷ|ty|tr|k|đồng|dong|vnđ|vnd)\b""")?.value
  val account = find("""(?:stk|số tài khoản|so tai khoan|số tk|so tk)\s*[:：]?\s*(\d(?:[ -]?\d){5,18})""")
  val holder = account?.let {
   val end = it.range.last + 1
   val upper = Regex("""\b[A-ZÀ-ỸĐ]{2,}(?:[ \t]+[A-ZÀ-ỸĐ]{1,}){1,4}\b""")
   upper.find(original.substring(end, minOf(original.length, end+100)))?.value
    ?: upper.find(original.substring(maxOf(0,it.range.first-80),it.range.first))?.value
    ?: find("""(?:tên|ten|chủ tk|chu tk|người nhận|nguoi nhan)\s*[:：]?\s*([^\d\n,;.]{3,60})""",
     original.substring(maxOf(0,it.range.first-90),minOf(original.length,end+100)))?.groupValues?.get(1)?.trim()
  }
  val foundBrands = brands.filter { (name, info) -> (listOf(name)+info.aliases).any {
   Regex("(?<![a-z0-9])"+Regex.escape(it)+"(?![a-z0-9])").containsMatchIn(normalized)
  } }.map { (name, info) -> Brand(display(name),info.official) }
  val authorities = linkedMapOf("cong an" to "công an", "toa an" to "tòa án", "vien kiem sat" to "viện kiểm sát", "dien luc" to "điện lực", "nha mang" to "nhà mạng", "thue" to "thuế", "bhxh" to "BHXH", "bao hiem xa hoi" to "BHXH")
  val company = find("""(?:công ty|cong ty|ứng dụng|ung dung|app)\s+([^,.;:\n]{2,40})""")?.groupValues?.get(1)?.trim()
  return Entities(money=money, account_number=account?.groupValues?.get(1)?.replace(Regex("\\D"),""), account_holder=holder,
   domains=extractUrls(original).map(::domainFromUrl).distinct(), brands=foundBrands,
   authority=authorities.entries.firstOrNull { Regex("\\b"+it.key+"\\b").containsMatchIn(normalized) }?.value,
   order_code=find("""(?:mã đơn(?: hàng)?|ma don(?: hang)?|đơn hàng|don hang)\s*[:#]?\s*([A-Z0-9][A-Z0-9-]{3,30})\b""")?.groupValues?.get(1), company=company, app_name=company)
 }
 fun generateQuestions(req: AnalyzeRequest, normalized: String, entities: Entities, signals: Map<String, Boolean>, level: Level,
  scenarioId: String? = null, answeredIds: Set<String> = emptySet()): List<Question> {
  val questions = mutableListOf<Question>()
  val sender = entities.sender ?: req.sender
  fun signal(key: String) = signals[key] == true
  fun add(id: String, text: String, yesSafe: Boolean = true) {
   questions += question(id,text,listOf(QuestionOption("yes","Có",if(yesSafe) -20 else 25),
    QuestionOption("no","Không",if(yesSafe) 25 else -15),QuestionOption("unknown","Chưa rõ",5)))
  }
  fun hit(pattern: String) = Regex(pattern).containsMatchIn(normalized)
  if(level == Level.RED) questions += question("already_acted","Bạn đã lỡ chuyển tiền, gửi mã hoặc bấm vào link chưa?",
   listOf(QuestionOption("yes","Đã làm",60,listOf("money_sent")),QuestionOption("no","Chưa làm",0)))
  val namedSender = sender.any { it.isLetter() } && req.sender_type != "phone"
  if(signal("asks_money") && (req.sender_in_contacts || namedSender)) questions += question("call_verify",
   "Bạn đã gọi cho $sender bằng số điện thoại quen thuộc để hỏi lại chưa?",listOf(
    QuestionOption("confirmed","Đã gọi, đúng là $sender nhờ",-35,listOf("verified_legit")),
    QuestionOption("denied","Đã gọi, $sender nói không hề nhắn",60,listOf("hacked_contact")),
    QuestionOption("unknown","Chưa gọi / không gọi được",10)))
  if(entities.account_number != null && entities.account_holder != null)
   add("holder_match","Tài khoản nhận tiền đứng tên ${entities.account_holder}. Đây có đúng là tên của $sender không?")
  for(domain in entities.domains) {
   val brand = entities.brands.firstOrNull { it.name.lowercase(Locale.ROOT).replace(" ","") in domain } ?: entities.brands.firstOrNull()
   if(brand != null && brand.official.none { domain == it || domain.endsWith(".$it") })
    add("brand_expected:$domain","Bạn có đang chờ tin từ ${brand.name} không? Link dẫn tới $domain, trang chính thức là ${brand.official[0]}.")
   else if(brand == null) add("link_expected:$domain","Bạn có đang chờ tin có đường dẫn tới $domain này không?")
  }
  if(signal("authority") || entities.authority != null) {
   add("authority_secret","Họ có dặn bạn giữ bí mật, không được kể với người nhà không?",false)
   add("authority_contact","Cơ quan ${entities.authority ?: "được nhắc tới"} có từng làm việc với bạn qua Zalo/tin nhắn chưa?")
  }
  if(signal("asks_otp_password") || signal("secret")) add("otp_initiated","Bạn có vừa tự đăng nhập hay đăng ký dịch vụ nào không?")
  if(hit("trung thuong|nhan qua|qua tang|nhan thuong|dong phi|phi nhan"))
   add("prize_participated","Bạn có tham gia chương trình nào của ${entities.brands.firstOrNull()?.name ?: "bên gửi tin"} không?")
  if(hit("viec lam|nhan viec|nhiem vu|hoa hong|tuyen dung")) add("job_deposit","Họ có yêu cầu bạn nạp tiền trước để nhận việc/hoa hồng không?",false)
  if(hit("chuyen nham|chuyen tien nham")) add("transfer_received","Bạn đã mở app ngân hàng (không bấm link) để kiểm tra thực sự có khoản ${entities.money ?: "tiền đó"} về chưa?")
  if(hit("shipper|don hang|giao hang")) add("order_expected","Bạn có đặt đơn hàng ${entities.order_code ?: "được nhắc tới"} này không?")
  if(hit("bat coc|gap nan|cap cuu|tai nan|tong tien")) add("relative_reached","Bạn đã gọi được cho người thân đó bằng số quen chưa?")
  if(!req.sender_in_contacts && (signal("asks_money") || signal("has_link"))) add("sender_known","Bạn có biết người/số $sender này không?")
  if(signal("asks_money") && !signal("urgency")) add("urgency","Người gửi có gọi điện hoặc nhắn thêm để giục bạn chuyển ngay không?",false)
  if(questions.isEmpty() && level == Level.YELLOW) add("independent_verify","Bạn đã kiểm tra tin này qua số điện thoại quen thuộc hoặc kênh chính thức chưa?")
  return questions.filter { it.id !in answeredIds }.take(3)
 }
 companion object {
  fun domainFromUrl(url: String): String = url.substringAfter("://",url).substringBefore('/').substringBefore('?').substringBefore('#').substringAfterLast('@').substringBefore(':').lowercase(Locale.ROOT).trimEnd('.')
  private fun question(id: String,text: String,options: List<QuestionOption>) = Question(id,text,"Câu trả lời giúp bạn kiểm tra tin nhắn trước khi làm theo.",options)
  private val displays = mapOf("vietcombank" to "Vietcombank","techcombank" to "Techcombank","vietinbank" to "VietinBank","bidv" to "BIDV","agribank" to "Agribank","mbbank" to "MB Bank","tpbank" to "TPBank","vpbank" to "VPBank","acb" to "ACB","sacombank" to "Sacombank","momo" to "MoMo","zalopay" to "ZaloPay","shopee" to "Shopee","lazada" to "Lazada","tiki" to "Tiki","viettel" to "Viettel","vnpt" to "VNPT","evn" to "EVN")
  fun display(name: String) = displays[name.lowercase(Locale.ROOT)] ?: name.replaceFirstChar { it.uppercaseChar() }
  fun applyAnswers(risk: Verdict, answers: List<Answer>, hardRuleFired: Boolean): Verdict {
   val unique = answers.distinctBy { it.question_id }
   if(unique.isEmpty()) return risk
   val deltas = unique.map { it.risk_delta.coerceIn(-40,60) }
   val delta = deltas.filter { it > 0 }.sum() + maxOf(-50,deltas.filter { it < 0 }.sum())
   var score = (risk.score + delta).coerceIn(0,100)
   if(hardRuleFired) score = maxOf(31,score)
   val flags = unique.flatMap { it.sets }.toSet()
   if("hacked_contact" in flags || "money_sent" in flags) score = maxOf(66,score)
   val level = if(score <= 30) Level.GREEN else if(score <= 65) Level.YELLOW else Level.RED
   val strongest = deltas.maxByOrNull { abs(it) } ?: 0
   val summary = when {
    "hacked_contact" in flags -> "Bạn xác nhận người quen phủ nhận tin nhắn; có dấu hiệu tài khoản bị chiếm đoạt."
    "money_sent" in flags -> "Bạn đã làm theo tin nhắn; cần xử lý khẩn cấp."
    strongest > 0 -> "Câu trả lời xác minh cho thấy cần thận trọng hơn."
    strongest < 0 -> "Câu trả lời xác minh giúp giảm nghi ngờ."
    else -> "Đã ghi nhận câu trả lời xác minh của bạn."
   }
   val previous = if(level == Level.GREEN || strongest < 0) risk.reasons.filterNot { it.startsWith("Mô hình AI") } else risk.reasons
   val advice = if("money_sent" in flags) listOf("Gọi ngay tổng đài ngân hàng yêu cầu phong tỏa giao dịch, báo công an 113 và bấm Lưu bằng chứng.")+risk.advice else risk.advice
   return risk.copy(score=score,level=level,hacked_contact_suspected=risk.hacked_contact_suspected || "hacked_contact" in flags,
    reasons=(listOf(summary)+previous).take(3),advice=advice.take(3))
  }
 }
}
