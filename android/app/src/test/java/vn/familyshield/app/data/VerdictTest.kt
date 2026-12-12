package vn.familyshield.app.data
import kotlinx.serialization.encodeToString
import org.junit.Assert.*
import org.junit.Test
class VerdictTest {
 @Test fun parsesContractAndRoundTrips() {
  val json = """{
   "event_id":"e9b8c5a2-2c45-4f2c-b3b6-ef784f35efee","level":"RED","score":100,
   "scenario_id":"bank_impersonation","scenario_vi":"Giả danh ngân hàng",
   "hacked_contact_suspected":false,"reasons":["Yêu cầu OTP"],
   "next_steps_predicted":["Chiếm quyền tài khoản"],"advice":["Không gửi mã"],
   "evidence":[{"type":"url","value":"https://example.vn","finding":"Giả mạo"}],
   "sources":[{"title":"Cảnh báo","url":"https://example.vn"}],
   "unavailable_checks":[],"analyzed_by":"rules","future_field":true
  }"""
  val verdict = WireJson.decodeFromString<Verdict>(json)
  assertEquals(Level.RED, verdict.level)
  assertEquals("Giả danh ngân hàng", verdict.scenario_vi)
  assertEquals(verdict, WireJson.decodeFromString<Verdict>(WireJson.encodeToString(verdict)))
 }
 @Test fun analyzePayloadUsesExactContractKeys() {
  val value = WireJson.encodeToString(AnalyzeRequest("id","sms","sender","phone",false,"[OTP]", received_at="2026-12-12T00:00:00Z"))
  assertTrue(value.contains("\"text_masked\""))
  assertTrue(value.contains("\"image_base64\":null"))
  assertTrue(value.contains("\"account_name_mismatch\":false"))
  assertFalse(value.contains("textMasked"))
 }
}
