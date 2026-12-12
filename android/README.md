# FamilyShield Android — offline

Cài APK là dùng, không cần máy chủ, tài khoản, đăng nhập hay cấu hình URL. Mọi phân tích diễn ra ngay trên điện thoại, tin nhắn không được gửi đi đâu. App không có quyền INTERNET. OCR dùng bản bundled `com.google.mlkit:text-recognition:16.0.1`, không cần tải mô hình.

Mở app → mở khóa bằng sinh trắc học/khóa màn hình → Đồng ý → cấp hoặc bỏ qua từng quyền → Hộp thư an toàn. Cần thiết lập khóa màn hình Android. Rút lại đồng ý trong Cài đặt sẽ xóa dữ liệu và quay về màn Đồng ý.

Phân tích dùng luật offline, BM25 trên `app/src/main/assets/scenarios.json`, heuristic URL và `brands.json`. Không có LLM hay tra cứu blacklist/báo cáo từ xa. GREEN nghĩa là chưa phát hiện dấu hiệu rõ ràng. Ảnh chia sẻ được OCR trên máy; ảnh không có chữ nhận YELLOW. Không lưu ảnh gốc hoặc ghi log nội dung tin nhắn.

Tin và hồ sơ văn phong được mã hóa trên máy, tự xóa sau thời hạn cấu hình. WorkManager không yêu cầu mạng; `repository.gate` bảo vệ việc xóa/rút đồng ý khỏi kết quả đến muộn. Nguồn trong verdict lấy từ kịch bản, không tải nội dung nguồn. Trình duyệt và chia sẻ PDF chỉ mở khi người dùng chủ động chọn.

## Build và kiểm tra

Mở `android/` bằng Android Studio, dùng JDK 17 và Android SDK 35, sync dependency rồi build APK debug/release. Không cần cấu hình backend. `Network.kt` và `Api.kt` được giữ để phát triển tương lai, không được khởi tạo/gọi trong luồng app hiện tại.

`LocalAnalyzerTest.kt` đọc assets từ file và gọi `RiskEngine` thuần JVM, không cần Context. Chạy `./gradlew :app:testDebugUnitTest` trên máy build của bạn. Gradle không được chạy trong phiên chỉnh sửa này.

Bản debug: nhấn giữ tiêu đề Hộp thư an toàn để mở Demo nội bộ, tạo SMS/Zalo giả và xem nhãn GREEN/YELLOW/RED. Bản release không có màn debug. Thử với chế độ máy bay, chia sẻ ảnh chứa chữ/ảnh trống và rút lại đồng ý khi có tin chờ.

Điểm khác với công thức backend: yêu cầu tiền từ người lạ khi không có tín hiệu nguy cơ độc lập được giới hạn YELLOW (tối đa 65), theo ca kiểm thử bắt buộc. BM25 không được coi là bằng chứng độc lập. Luật RED cứng luôn ưu tiên.
