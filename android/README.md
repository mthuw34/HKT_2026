# FamilyShield Android

Ứng dụng Kotlin/Compose, package `vn.familyshield.app`, minSdk 29, compileSdk/targetSdk 35. API, các khóa JSON và ranh giới riêng tư tuân theo `../docs/ARCHITECTURE.md`.

## Yêu cầu và mở dự án

- Android Studio bản hỗ trợ AGP 8.7.3, JDK **17**, Android SDK Platform 35, Build Tools tương ứng, emulator API 29 trở lên (khuyến nghị API 35).
- Gradle **8.9**. Máy phát triển cần có mạng để tải SDK/dependency lần đầu, hoặc đã có đầy đủ cache. Máy dùng để viết dự án này không có SDK/mạng nên **chưa build hay chạy bộ test Gradle**.
- Trong Android Studio chọn **File → Open → thư mục `android/`**, không mở thư mục gốc như dự án Gradle. Chọn Gradle JDK 17 trong Settings → Build, Execution, Deployment → Build Tools → Gradle.

## Tạo Gradle wrapper bằng Android Studio

Repo cố ý không chứa file nhị phân, kể cả `gradle-wrapper.jar`. Android Studio không kèm sẵn mọi phiên bản Gradle.

1. Trên máy có mạng/cache, chuẩn bị bản phân phối Gradle 8.9, giải nén, ví dụ `C:\Tools\gradle-8.9`.
2. Trong Settings → Build Tools → Gradle chọn dùng Gradle từ **Specified location / local installation**, trỏ tới thư mục trên; JDK 17. Nhãn tùy phiên bản Android Studio.
3. Mở Terminal tích hợp của Android Studio tại `android/`, chạy PowerShell:

   ```powershell
   & 'C:\Tools\gradle-8.9\bin\gradle.bat' wrapper --gradle-version 8.9 --distribution-type bin
   ```

   macOS/Linux: `/path/to/gradle-8.9/bin/gradle wrapper --gradle-version 8.9 --distribution-type bin`.
4. Lệnh này tạo `gradlew`, `gradlew.bat`, `gradle/wrapper/gradle-wrapper.properties` và JAR **trên máy của bạn**. Chuyển Gradle distribution sang Wrapper rồi Sync Project. Nếu IDE chưa sync vì thiếu wrapper, vẫn có thể mở Terminal và chạy bước 3 trước.
5. Từ Terminal:

   ```powershell
   .\gradlew.bat :app:testDebugUnitTest :app:assembleDebug
   ```

Không có cấu hình ký release hay khóa ký được đưa vào repo.

## `local.properties`

Android Studio tự ghi `sdk.dir`. Thêm các mục sau (file đã được gitignore):

```properties
sdk.dir=C:/Users/your-name/AppData/Local/Android/Sdk
familyshield.baseUrl=http://10.0.2.2:8000/
# Danh sách SPKI pin SHA-256, ngăn bằng dấu phẩy; áp dụng cho hostname BASE_URL.
familyshield.certificatePins=
```

URL phải có `/` cuối, không chứa thông tin đăng nhập. `BASE_URL` và `CERTIFICATE_PINS` được tạo trong BuildConfig. HTTP chỉ được chấp nhận cho `10.0.2.2`/`localhost` ở debug; network security config của release cấm toàn bộ cleartext và preReleaseBuild kiểm tra HTTPS. Các kết nối HTTPS giới hạn TLS 1.3, không tự theo redirect.

**TODO trước triển khai:** đặt backend HTTPS tại Việt Nam và cấu hình pin hiện tại cùng pin dự phòng, kiểm thử quy trình đổi chứng chỉ. Pin rỗng chủ động tắt CertificatePinner; không coi bản cấu hình mặc định là cấu hình phát hành. Pin ví dụ có dạng `sha256/<base64-SPKI>`; không dùng chuỗi ví dụ làm pin thật. Không có HTTP logging interceptor.

## Chạy với backend trên emulator

1. Chạy backend của repo trên máy host, cổng 8000, lắng nghe địa chỉ emulator truy cập được. `10.0.2.2` là host từ Android Emulator. Nếu dùng `adb reverse tcp:8000 tcp:8000`, có thể dùng `http://localhost:8000/`.
2. Thiết lập PIN/mật khẩu khóa màn hình emulator trong Android Settings. App bắt buộc sinh trắc học hoặc khóa màn hình trước khi đọc giao diện. API 29 dùng BIOMETRIC_WEAK + DEVICE_CREDENTIAL do giới hạn AndroidX; API 30+ dùng BIOMETRIC_STRONG + DEVICE_CREDENTIAL. App khóa lại khi ra nền và chặn ảnh chụp màn hình.
3. Run cấu hình `app` debug. Nhập SĐT; lấy OTP demo từ **log backend**, nhập để đăng nhập. App không tự đọc hay tự điền OTP đăng nhập. UUID thiết bị được sinh một lần và lưu mã hóa; rút lại đồng ý sẽ xóa định danh này.
4. Đọc và đồng ý nội dung riêng tư, rồi đi qua từng quyền. Có thể bỏ qua từng bước. Truy cập thông báo cần bật thủ công trong Settings và quay lại bấm Tiếp tục.
5. Gửi tin demo (sau khi cấp quyền SMS và đồng ý):

   ```shell
   adb emu sms send 0909123456 "Cong an yeu cau chuyen khoan 20 trieu vao STK 123456789, gui ma OTP 123456 de xac minh"
   adb emu sms send 0909123456 "Muon tien gap, khong nghe may duoc. Chu tai khoan: TRAN VAN B"
   ```

6. Nhấn giữ tiêu đề **Hộp thư an toàn** trong debug để mở màn demo SMS/Zalo. Điền người gửi khớp tên danh bạ để kiểm tra nhánh người thân. Route debug không được đăng ký trong release.
7. Chia sẻ `text/plain` hoặc `image/*` từ ứng dụng khác vào FamilyShield. Mọi share đều qua khóa màn hình, đăng nhập, đồng ý và các lựa chọn nguồn.
8. Tắt mạng rồi gửi tin nguy cơ: tin được lưu YELLOW với “Chưa kiểm tra được, hãy cẩn thận”. Bật mạng để WorkManager gửi và cập nhật. Nếu refresh token hết hạn, đăng nhập lại để tiếp tục hàng đợi.

## Các quyền và lý do

| Quyền | Lý do / cách hoạt động |
|---|---|
| INTERNET, ACCESS_NETWORK_STATE | Gọi API, chỉ chạy phân tích nền khi có mạng. |
| POST_NOTIFICATIONS (API 33+) | Cảnh báo RED bằng heads-up, nhấn mở chi tiết sau mở khóa. |
| RECEIVE_SMS + READ_SMS | Nhận SMS multipart; READ_SMS được giải thích và xin cùng bước SMS. Bản này chỉ xử lý tin mới, chưa quét toàn bộ SMS cũ. |
| READ_CONTACTS | Phân biệt người quen, lấy tên/số thật để xác minh và xây hồ sơ văn phong trên máy. Không gửi danh bạ lên backend. |
| Notification access | Quyền đặc biệt trong Settings, chỉ lấy preview Zalo (`com.zing.zalo`) và Messenger (`com.facebook.orca`), bỏ group summary, dedup SHA-256 trong 2 phút. |
| USE_BIOMETRIC | Bảo vệ mở ứng dụng; cho phép dùng khóa màn hình. |
| URI read grant của share | Chỉ đọc nội dung người dùng chủ động chia sẻ; không xin quyền đọc toàn bộ thư viện ảnh. |

Không dùng AccessibilityService, quyền vẽ đè, CALL_PHONE hay SEND_SMS. Các nút gọi dùng ACTION_DIAL; báo người thân dùng ACTION_SENDTO/smsto để người dùng tự gửi. Nếu không còn quyền danh bạ hoặc không tìm thấy số, app không lấy số từ nội dung tin để gọi thay thế. Quyền SMS/READ_SMS còn chịu điều kiện phân phối của cửa hàng ứng dụng.

## Luồng dữ liệu và giới hạn cần biết

- `domain/Signals.kt`: PiiMasker, LocalPrefilter và ContactStyleProfiler thuần Kotlin. Che OTP 4–8 số cạnh mã/ma/OTP (kể cả số cách nhau), CCCD 12 số, thẻ 13–19 số và mật khẩu. Bộ lọc chạy trên nội dung gốc trong RAM; chỉ nội dung đã che được ghi Room và đưa vào request. Regex là lớp phòng vệ theo mẫu, cần bổ sung mẫu thực tế khi triển khai.
- Người lạ luôn được kiểm tra. Người trong danh bạ chỉ gửi khi có tiền/STK/mã/link, độ lệch văn phong > 0,6 hoặc chủ tài khoản không khớp hay từ khóa nguy cơ. Hồ sơ gồm tỉ lệ dấu, độ dài trung bình, histogram 24 giờ, từ xưng hô; học từ lịch sử **tin mới app đã thu nhận**, không upload hay nhập toàn bộ lịch sử chat. Cần ít nhất 5 mẫu để dùng độ lệch/giờ bất thường. Không học các tin có nguy cơ để hạn chế đầu độc baseline. Tên chủ TK chỉ nhận diện từ các nhãn rõ như “chủ TK”, “người thụ hưởng”; không phải xác minh chủ tài khoản ngân hàng.
- Ảnh: ML Kit OCR Latin **bundled** chạy trên máy, không tải mô hình khi sử dụng. Vì OCR có thể bỏ sót vùng nhạy cảm, app không gửi bất kỳ pixel gốc nào: dựng JPEG mới từ **bản chữ OCR đã che** rồi gửi `image_base64` cùng `text_masked`. Không giữ bố cục/logo/QR của ảnh gốc; kết quả chủ yếu dựa vào chữ OCR, có thể thiếu chữ/sai dấu. Ảnh gửi ≤ 4 MiB, không EXIF, không lưu ảnh gốc hoặc thumbnail. Nếu OCR lỗi, không gửi ảnh. Ảnh dựng có giới hạn trang, toàn bộ bản chữ vẫn đi trong `text_masked`.
- Queue text lưu trong Room nên sống qua mất mạng/đóng tiến trình. Queue ảnh chỉ giữ tối đa 6 ảnh đã dựng trong RAM; không đặt ảnh trong WorkManager Data hay tệp. Khi RAM/tiến trình mất ảnh, giữ YELLOW và yêu cầu chia sẻ lại; đây là lựa chọn có chủ đích để tuân thủ hợp đồng **không lưu ảnh gửi phân tích**.
- SQLCipher dùng passphrase ngẫu nhiên 32 byte, bọc AES/GCM bởi Android Keystore; token, device ID, consent timestamp và cài đặt ở EncryptedSharedPreferences. Không backup/cloud/device transfer. Không dùng fallback mở DB dạng rõ khi lỗi khóa; không ghi nội dung/SĐT vào log.
- `/v1/analyze` dùng đúng tên trường JSON trong hợp đồng. OkHttp Authenticator đồng bộ refresh khi gặp 401 và chỉ thử lại một lần, không gửi bearer đến các endpoint auth. Lỗi mạng/server/parse giữ YELLOW và retry với exponential backoff. JSON Verdict không hợp lệ hoặc sai event_id không được áp dụng. App không triển khai gửi report tự động.
- RED có nhãn ngay trên bong bóng, notification heads-up chữ 22sp (hiển thị thực tế còn tùy cài đặt DND/channel của hệ thống), TTS `vi-VN` tùy chọn mặc định tắt. TTS cần giọng Việt đã cài trên thiết bị. GREEN không gắn nhãn.
- Thời gian lưu mặc định 90 ngày, chọn 30/90/180; WorkManager dọn mỗi 24 giờ, việc thực thi có thể bị Android trì hoãn. Đổi thời gian lưu cũng yêu cầu dọn ngay. Profile cũ và PDF riêng cũng được dọn. Xóa dữ liệu/thu hồi đồng ý dùng chung mutex với thu nhận/phân tích/xuất bằng chứng để kết quả cũ không ghi trở lại sau khi xóa xong.
- “Xóa tất cả dữ liệu” xóa kho tin, profile, ảnh tạm, PDF riêng và notification; giữ đăng nhập/đồng ý/cấu hình. “Rút lại đồng ý” xóa những dữ liệu đó, xóa token, device ID, thời điểm đồng ý, cài đặt người dùng và đăng xuất. Vật liệu khóa DB vẫn cần để mở DB rỗng. Quyền hệ thống có thể thu hồi bằng các nút mở Settings; Android không cho app tự tắt Notification access thay người dùng.
- PDF dùng PdfDocument, phân trang và ghi thời gian, các tin cùng liên hệ/người gửi, nội dung đã che, verdict, SHA-256 của bản ghi UTF-8 chuẩn. PDF được mã hóa AES/GCM trong `files/evidence/*.pdf.enc`. Khi **chủ động bấm Chia sẻ**, giải mã sang PDF tạm trong `cache/evidence/`, chỉ cấp URI quyền đọc qua FileProvider và yêu cầu dọn sau khoảng 10 phút bằng WorkManager. Bản sao do ứng dụng nhận lưu nằm ngoài khả năng xóa của FamilyShield. SHA-256 là kiểm tra toàn vẹn nội dung, không phải chữ ký số hay chứng nhận pháp lý.

## Kiểm tra

Có 11 test JUnit JVM trong `app/src/test`: PiiMasker, LocalPrefilter, ContactStyleProfiler (tên chủ TK, giờ lạ, độ lệch/từ chối gọi), parse và round-trip Verdict mẫu, các khóa AnalyzeRequest. Chạy bằng `:app:testDebugUnitTest` sau khi thiết lập SDK/dependency.

Trên máy hiện tại đã kiểm tra XML parse, tham chiếu string resource, version catalog TOML, không có binary; chạy 9 smoke check trực tiếp với java.util.regex trên các regex lấy từ PiiMasker. **Chưa chạy JUnit/Gradle, chưa xác minh bằng emulator/Android Studio** do thiếu SDK, Gradle và mạng. Chưa kiểm thử instrumentation, SQLCipher trên thiết bị, refresh đồng thời thực tế, OCR tiếng Việt, biometrics API 29/35 hay layout trên thiết bị. Các kiểm tra đó cần làm khi mở dự án trong môi trường Android.

Danh sách đầy đủ file được tạo nằm trong `FILES.txt`.
