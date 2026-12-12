package vn.familyshield.app.domain
import org.junit.Assert.*
import org.junit.Test
class PiiMaskerTest {
 private val masker = PiiMasker()
 @Test fun masksOtpBeforeAndAfterMarker() {
  assertEquals("Mã OTP: [OTP]", masker.mask("Mã OTP: 123456"))
  assertEquals("[OTP] la ma xac nhan", masker.mask("123456 la ma xac nhan"))
  assertFalse(masker.mask("Gửi mã 4567 ngay").contains("4567"))
  assertFalse(masker.mask("otp 12345678").contains("12345678"))
  assertEquals("OTP: [OTP]", masker.mask("OTP: 123 456"))
  assertEquals("Mã: [CCCD]", masker.mask("Mã: 012345678901"))
 }
 @Test fun masksIdentityCardAndBankCard() {
  assertEquals("CCCD [CCCD]", masker.mask("CCCD 012345678901"))
  assertEquals("Thẻ [SO_THE]", masker.mask("Thẻ 4111 1111 1111 1111"))
  assertEquals("[SO_THE]", masker.mask("1234567890123456789"))
 }
 @Test fun masksPasswordAndPreservesOrdinaryText() {
  assertEquals("mật khẩu: [MAT_KHAU]", masker.mask("mật khẩu: Secret@ABC"))
  assertEquals("Chào mẹ, con về lúc 18 giờ", masker.mask("Chào mẹ, con về lúc 18 giờ"))
 }
}
