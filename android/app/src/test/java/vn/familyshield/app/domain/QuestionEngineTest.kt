package vn.familyshield.app.domain

import java.io.File
import kotlinx.serialization.encodeToString
import org.junit.Assert.*
import org.junit.Test
import vn.familyshield.app.data.*

class QuestionEngineTest {
 private fun asset(name: String) = listOf(File("src/main/assets/$name"), File("app/src/main/assets/$name"), File("android/app/src/main/assets/$name")).first { it.isFile }.readText(Charsets.UTF_8)
 private val engine = RiskEngine(asset("scenarios.json"), asset("brands.json"))
 private val questions = QuestionEngine(asset("brands.json"), engine::extractUrls)
 private val money = "Mẹ ơi con cần gấp, chuyển giúp con 5 triệu vào STK 0123456789 TRAN VAN B"
 private fun req(text: String, contact: Boolean = false) = AnalyzeRequest("test","sms","Nam","display_name",contact,text,received_at="2026-12-12T00:00:00Z")
 private fun answer(q: Question, id: String): Answer = q.options.first { it.id == id }.let { Answer(q.id,it.id,it.risk_delta,it.sets) }
 private fun base(score: Int = 0) = Verdict("test",Level.GREEN,score,hacked_contact_suspected=false,reasons=listOf("Một","Hai","Ba"),next_steps_predicted=emptyList(),advice=emptyList(),evidence=emptyList(),sources=emptyList(),analyzed_by="rules")
 @Test fun contactAndHolder() {
  val v = engine.analyze(req(money,true)); val q = v.questions.associateBy { it.id }
  assertTrue(q.containsKey("call_verify")); assertTrue(q.getValue("holder_match").text.contains("TRAN VAN B"))
  assertTrue(q.getValue("holder_match").text.contains("Nam")); assertTrue(v.questions.size <= 3)
 }
 @Test fun fakeBrand() {
  assertTrue(engine.analyze(req("Xác thực tại vietcombank-xacthuc.com")).questions.any { "vietcombank-xacthuc.com" in it.text && "vietcombank.com.vn" in it.text && "Vietcombank" in it.text })
 }
 @Test fun greenNoQuestions() {
  val v = engine.analyze(req("Chiều nay mẹ nấu canh chua nhé")); assertEquals(Level.GREEN,v.level); assertTrue(v.questions.isEmpty())
 }
 @Test fun deniedAndNoRepeat() {
  val r = req(money,true); val first = engine.analyze(r)
  val v = engine.analyze(r.copy(answers=listOf(answer(first.questions.first { it.id == "call_verify" },"denied"))))
  assertEquals(Level.RED,v.level); assertTrue(v.hacked_contact_suspected); assertEquals(1,v.answered)
  assertFalse(v.questions.any { it.id == "call_verify" })
 }
 @Test fun confirmedReducesYellow() {
  val r = req("Chuyển giúp con 5 triệu vào STK 0123456789",true); val first = engine.analyze(r)
  assertEquals(Level.YELLOW,first.level); assertFalse(first.hard_rule_fired)
  val v = engine.analyze(r.copy(answers=listOf(answer(first.questions.first { it.id == "call_verify" },"confirmed"))))
  assertTrue(v.score < first.score)
 }
 @Test fun hardRuleFloor() {
  val r = req("Gửi mã OTP cho tôi"); val first = engine.analyze(r)
  assertEquals(Level.RED,first.level); assertTrue(first.hard_rule_fired)
  val safe = first.questions.map { q -> answer(q,q.options.minByOrNull { it.risk_delta }!!.id) }
  val v = engine.analyze(r.copy(answers=safe)); assertNotEquals(Level.GREEN,v.level); assertTrue(v.score >= 31)
  assertNotEquals(Level.GREEN,engine.analyze(r.copy(answers=(0..9).map { Answer("$it","safe",-999) })).level)
 }
 @Test fun alreadyActed() {
  val r = req("Gửi mã OTP cho tôi"); val first = engine.analyze(r)
  val v = engine.analyze(r.copy(answers=listOf(answer(first.questions.first { it.id == "already_acted" },"yes"))))
  assertEquals(Level.RED,v.level); assertTrue("113" in v.advice[0]); assertFalse(v.questions.any { it.id == "already_acted" })
 }
 @Test fun deltaFlagsSummaryAndDuplicates() {
  val original = base(); val v = QuestionEngine.applyAnswers(original,listOf(Answer("x","x",999,listOf("unknown_flag"))),false)
  assertEquals(60,v.score); assertFalse(v.hacked_contact_suspected); assertEquals(3,v.reasons.size); assertNotEquals(original.reasons,v.reasons); assertEquals(0,original.score)
  assertEquals(50,QuestionEngine.applyAnswers(base(100),(0..2).map { Answer("$it","yes",-999) },false).score)
  val a = Answer("x","yes",20); assertEquals(20,QuestionEngine.applyAnswers(base(),listOf(a,a),false).score)
 }
 @Test fun relevantGroups() {
  linkedMapOf("Công an yêu cầu giữ bí mật" to "authority_secret", "Gửi mã OTP giúp tôi" to "otp_initiated",
   "Bạn trúng thưởng Shopee, đóng phí nhận quà" to "prize_participated", "Tuyển dụng làm nhiệm vụ nhận hoa hồng" to "job_deposit",
   "Tôi chuyển nhầm 5 triệu" to "transfer_received", "Shipper giao đơn hàng AB1234" to "order_expected",
   "Người thân bị bắt cóc gặp nạn" to "relative_reached", "Chuyển giúp mình 2 triệu nhé" to "urgency").forEach { (text,id) ->
   val r = req(text).copy(sender="0901234567",sender_type="phone")
   val normalized = RiskEngine.normalizeText(text)
   val q = questions.generateQuestions(r,normalized,questions.extractEntities(text),engine.analyze(r).signals,Level.YELLOW)
   assertTrue("$id: $text",q.any { it.id == id })
  }
 }
 @Test fun entities() {
  val e = questions.extractEntities("Nhận [MONEY] vào STK 0123456789 TRAN VAN B, mã đơn AB1234, công ty ABC")
  assertEquals("[MONEY]",e.money); assertEquals("0123456789",e.account_number); assertEquals("TRAN VAN B",e.account_holder)
  assertEquals("AB1234",e.order_code); assertEquals("ABC",e.company); assertEquals(e.company,e.app_name)
 }
 @Test fun emergencyAndHackedTogether() {
  val v = QuestionEngine.applyAnswers(base(10),listOf(Answer("x","yes",-40,listOf("money_sent","hacked_contact"))),false)
  assertEquals(Level.RED,v.level); assertTrue(v.hacked_contact_suspected); assertTrue("113" in v.advice[0])
  val r = req(money,true).copy(answers=listOf(Answer("x","yes",-40,listOf("money_sent","hacked_contact"))))
  assertTrue("113" in engine.analyze(r).advice[0])
 }
 @Test fun strongestSummaryAndAiRemoval() {
  val v = QuestionEngine.applyAnswers(base(80).copy(reasons=listOf("Mô hình AI nhận định giống tin lừa đảo","Hai","Ba")),listOf(Answer("a","yes",-35)),false)
  assertEquals("Câu trả lời xác minh giúp giảm nghi ngờ.",v.reasons[0]); assertFalse(v.reasons.any { it.startsWith("Mô hình AI") })
 }
 @Test fun priorityLimitAndAnsweredFiltering() {
  val r = req(money + " https://vietcombank-xacthuc.com/login",true); val v = engine.analyze(r)
  assertEquals(listOf("already_acted","call_verify","holder_match"),v.questions.map { it.id })
  val next = engine.analyze(r.copy(answers=v.questions.map { answer(it,it.options.last().id) }))
  assertTrue(next.questions.size <= 3); assertTrue(next.questions.none { q -> v.questions.any { it.id == q.id } })
 }
 @Test fun oldJsonAndAnswersRoundTrip() {
  val old = """{"event_id":"old","level":"GREEN","score":0,"hacked_contact_suspected":false,"reasons":[],"next_steps_predicted":[],"advice":[],"evidence":[],"sources":[],"analyzed_by":"rules"}"""
  val decoded = WireJson.decodeFromString<Verdict>(old)
  assertTrue(decoded.questions.isEmpty()); assertEquals(0,decoded.answered); assertTrue(decoded.answers.isEmpty())
  val v = decoded.copy(answers=listOf(Answer("x","yes",60,listOf("money_sent"))),answer_labels=listOf("Đã làm"))
  assertEquals(v,WireJson.decodeFromString<Verdict>(WireJson.encodeToString(v)))
 }
}
