package vn.familyshield.app.domain
import org.junit.Assert.*
import org.junit.Test
class ContactStyleProfilerTest {
 private val profiler = ContactStyleProfiler()
 private fun history(): StyleProfile {
  var result = StyleProfile()
  repeat(10) { result = profiler.update(result, "Mẹ ơi con về ăn cơm nhé", 18) }
  return result
 }
 @Test fun detectsAccountOwnerMismatchWithoutAccents() {
  assertTrue(profiler.signals(history(), "STK 123456789; tên chủ TK: Trần Văn B", 18, "Nguyễn Văn A").account_name_mismatch)
  assertFalse(profiler.signals(history(), "STK 123456789; chu tai khoan: NGUYEN VAN A", 18, "Nguyễn Văn A").account_name_mismatch)
 }
 @Test fun detectsUnusualHourOnlyAfterEnoughHistory() {
  assertTrue(profiler.signals(history(), "Chào mẹ", 3, "Mẹ").unusual_hour)
  assertFalse(profiler.signals(history(), "Chào mẹ", 19, "Mẹ").unusual_hour)
  assertFalse(profiler.signals(StyleProfile(), "Chào mẹ", 3, "Mẹ").unusual_hour)
 }
 @Test fun refusalAndDeviationAreBounded() {
  val signals = profiler.signals(history(), "Dang hop, khong nghe may duoc, chuyen khoan gap", 3, "Mẹ")
  assertTrue(signals.refuses_call)
  assertTrue(signals.style_deviation in 0.0..1.0)
  assertTrue(signals.style_deviation > 0.6)
 }
}
