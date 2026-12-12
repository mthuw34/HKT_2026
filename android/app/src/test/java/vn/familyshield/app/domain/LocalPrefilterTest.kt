package vn.familyshield.app.domain
import org.junit.Assert.*
import org.junit.Test
import vn.familyshield.app.data.ContactSignals
class LocalPrefilterTest {
 private val filter = LocalPrefilter()
 @Test fun unknownAndLinksAreChecked() {
  assertTrue(filter.shouldSend("Chào bạn", false))
  assertTrue(filter.shouldSend("Xem https://example.vn", true))
 }
 @Test fun contactMessagesRemainLocalUnlessRisky() {
  assertFalse(filter.shouldSend("Con về ăn cơm nhé", true))
  listOf("Chuyển khoản 2 triệu", "muon tien 500k", "gui ma OTP", "STK 123456789", "gui mat khau").forEach {
   assertTrue(it, filter.shouldSend(it, true))
  }
  assertTrue(filter.shouldSend("Xin chao", true, ContactSignals(style_deviation = 0.61)))
  assertFalse(filter.shouldSend("Xin chao", true, ContactSignals(style_deviation = 0.6)))
 }
 @Test fun vietnameseRiskWordsSupportAccents() {
  listOf("Công an", "cong an", "Trúng thưởng", "khóa tài khoản", "VNeID").forEach { assertTrue(it, filter.hasRisk(it)) }
 }
}
