<!-- HKT_2026 -->
# FamilyShield – Lá chắn chống lừa đảo cho gia đình

> Dự án tham dự **HACKATHON 2026** — Chủ đề **AI Defends & Anti-Scam**.

## Bài toán

Lừa đảo trực tuyến tại Việt Nam ngày càng tinh vi, gây ra hơn 8.000 tỷ đồng thiệt hại năm 2025 theo Bộ Công an, trong đó người cao tuổi và các gia đình là nhóm dễ bị tổn thương nhất. FamilyShield đóng vai trò lá chắn hỗ trợ phát hiện sớm tin nhắn lừa đảo ngay trên điện thoại mà vẫn bảo vệ quyền riêng tư của người dùng.


## 🤖 Mô hình AI phát hiện lừa đảo
- Mô hình hồi quy logistic trên đặc trưng n-gram (băm FNV-1a), **chạy được cả trên máy chủ lẫn offline trên điện thoại** (file 1 MB).
- Huấn luyện trên **2.394 SMS thật** (bộ dữ liệu CC BY 4.0, xem NOTICE.md) + **832 tin chat tổng hợp**.
- Kết quả trên **597 SMS thật chưa từng thấy khi huấn luyện**: bắt được **97,5%** tin lừa đảo, báo nhầm **9,6%** (hệ thống luật ban đầu báo nhầm 68,6%). Chi tiết: [backend/data/ml/evaluation.md](backend/data/ml/evaluation.md).
- Luật cứng vẫn là lớp an toàn cuối: tin đòi OTP, link giả ngân hàng, giả công an đòi tiền luôn 🔴 dù mô hình nói gì.
- Huấn luyện lại: `cd backend` → `python scripts/train_model.py` → `python scripts/evaluate.py` (tự chép mô hình sang app Android).

## 🚀 Chạy nhanh bản WEB demo (Windows)
1. Cài Python 3.11+.
2. Bấm đúp file **`chay_web.bat`**, trình duyệt sẽ tự mở http://localhost:8000.
3. Bấm một kịch bản mẫu (ví dụ "Nick người thân bị hack") → **Kiểm tra** → xem nhãn cảnh báo ngay trên tin nhắn.

> Trang demo và API `/demo/analyze` (không cần đăng nhập) **chỉ bật khi `APP_ENV` khác `production`**.


## 📱 Chạy bản APP trên điện thoại Android
**Cài APK là dùng được ngay, không cần máy chủ, không cần đăng nhập.** Toàn bộ phân tích chạy offline trên điện thoại (app không xin quyền Internet, tin nhắn không rời khỏi máy).
1. Cài file APK (build theo `android/README.md`).
2. Mở app → mở khóa → đồng ý → cấp quyền SMS, danh bạ, thông báo.
3. Nhắn thử tin lừa đảo từ một máy khác, hoặc chia sẻ ảnh chụp tin nhắn vào app → hiện cảnh báo 🔴/🟡/🟢.

## Tính năng chính

- **Đa nguồn thu nhận an toàn**: kiểm tra SMS, phần chữ xem trước từ thông báo Zalo/Messenger (qua NotificationListener) và ảnh người dùng chủ động chia sẻ vào app (OCR trên máy).
- **Phát hiện tài khoản người thân bị chiếm**: kiểm tra cả tin nhắn từ danh bạ dựa trên hồ sơ văn phong và dấu hiệu bất thường tính cục bộ trên máy.
- **Cảnh báo trực quan, dễ hiểu**: gắn nhãn mức độ nguy cơ 🔴/🟡/🟢 ngay trong "Hộp thư an toàn", phát thông báo nổi khi gặp mức 🔴, kèm lý do, dự đoán bước tiếp theo của kẻ gian và lời khuyên bằng tiếng Việt.
- **Phân tích nhiều lớp trên backend**: kết hợp so khớp kịch bản lừa đảo tiếng Việt (RAG/BM25), kiểm tra liên kết với PhishFinder, luật cứng, lớp chống prompt injection 3 lớp và LLM.
- **Ưu tiên quyền riêng tư**: che dữ liệu nhạy cảm (OTP, CCCD, số thẻ, mật khẩu) trên máy trước khi gửi phân tích; lưu mã hóa cục bộ; máy chủ không lưu nội dung tin nhắn hay ảnh.
- **Hỗ trợ xử lý sự cố**: lưu bằng chứng dạng PDF kèm mã kiểm tra toàn vẹn SHA-256, gọi xác minh người thân bằng đúng số trong danh bạ và mở sẵn SMS báo người thân nghi bị hack.

## Sơ đồ luồng xử lý

```text
Tin đến (SMS | thông báo Zalo/Messenger | ảnh chia sẻ)
 → [Máy] che dữ liệu nhạy cảm (OTP, số thẻ, CCCD, mật khẩu)
 → [Máy] lưu mã hóa vào kho cục bộ (Room + SQLCipher/Keystore, tự xóa sau 90 ngày)
 → [Máy] bộ lọc sơ bộ:
      - người gửi lạ, có link, STK, số tiền, từ khóa nguy cơ  → gửi máy chủ
      - người thân: so hồ sơ văn phong + dấu hiệu bị hack
          bình thường → dừng (không rời máy) | bất thường → gửi máy chủ
 → [Máy chủ VN] POST /v1/analyze → so khớp kịch bản (RAG) + PhishFinder + luật cứng + LLM
 → [Máy chủ] trả Verdict, XÓA nội dung khỏi bộ nhớ
 → [Máy] gắn nhãn 🔴/🟡/🟢 lên tin, thông báo nổi nếu 🔴
 → [Người dùng chủ động] Lưu bằng chứng (PDF + SHA-256) | Gọi người thân bằng số danh bạ | Báo người thân bị hack qua SMS
```

Chi tiết hợp đồng API và cơ chế chấm điểm xem tại [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Cấu trúc thư mục

```text
.
├── docs/
│   └── ARCHITECTURE.md          # Kiến trúc tổng thể và hợp đồng giữa các thành phần
├── backend/
│   ├── app/                     # Mã nguồn FastAPI, pipeline phân tích và lớp bảo vệ (guard/)
│   ├── data/scenarios/          # Thư viện kịch bản lừa đảo tiếng Việt (*.yaml)
│   ├── scripts/demo_cli.py      # Công cụ dòng lệnh chạy thử pipeline phân tích
│   ├── third_party/             # Mã nguồn mở kế thừa (phishfinder/, dundun/)
│   ├── .env.example             # Mẫu biến môi trường cho backend
│   └── requirements.txt         # Danh sách thư viện Python
├── android/                     # Ứng dụng Android (Kotlin/Compose) và android/README.md
├── NOTICE.md                    # Danh mục mã nguồn mở kế thừa và giấy phép
└── README.md                    # Tài liệu tổng quan dự án
```

## Hướng dẫn chạy Backend

1. Tạo môi trường ảo và cài đặt thư viện từ thư mục gốc của repo:

```bash
python -m venv .venv
# Kích hoạt môi trường ảo (Windows PowerShell: .\.venv\Scripts\Activate.ps1 | macOS/Linux: source .venv/bin/activate)
pip install -r backend/requirements.txt
```

2. Sao chép `backend/.env.example` thành `backend/.env` và cập nhật các khóa bí mật (`JWT_SECRET`, `INDICATOR_PEPPER`, `ENCRYPTION_KEY`; có thể để trống `ANTHROPIC_API_KEY` nếu chạy không cần LLM). Trong bản demo, OTP đăng nhập được in ra log máy chủ, không gửi SMS thật.

3. Di chuyển vào thư mục `backend` để khởi chạy máy chủ, chạy kiểm thử hoặc thử nhanh bằng CLI:

```bash
cd backend
uvicorn app.main:app --reload
python -m pytest -q
python scripts/demo_cli.py "Cong an yeu cau chuyen tien xac minh tai khoan va gui ma OTP"
```

## Hướng dẫn chạy Android

Ứng dụng Android viết bằng Kotlin/Compose (`minSdk 29`, `targetSdk 35`, JDK 17, Gradle 8.9). Xem chi tiết cách mở dự án trong Android Studio, tạo Gradle wrapper, cấu hình `local.properties` và chạy kết nối với backend trên emulator tại [android/README.md](android/README.md).

## Bảo mật & tuân thủ

Tóm tắt theo mục 6 của [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md):

- **Đường truyền**: HTTPS/TLS 1.3; hỗ trợ ghim chứng chỉ (certificate pinning) khi triển khai.
- **Trên máy**: lưu trữ bằng Room + SQLCipher với khóa bọc bởi Android Keystore; mở app bằng sinh trắc học/khóa màn hình; tự xóa sau 90 ngày. Không dùng AccessibilityService, không xin tài khoản Zalo/Facebook, không ghi âm cuộc gọi và không gửi OTP ra khỏi máy.
- **Trên máy chủ**: không lưu nội dung tin nhắn/ảnh; chỉ lưu chỉ số kẻ gian đã băm (SHA-256 + pepper) và số lượt báo cáo, mã hóa AES-256-GCM; nhật ký chỉ ghi `event_id`, `level`, `scenario_id`, thời gian (không ghi nội dung hay SĐT dạng rõ).
- **Xác thực & AI**: xác thực OTP qua SĐT và JWT (access 15 phút, refresh 30 ngày; OTP và refresh token lưu dạng băm); che PII trước khi gửi LLM, chống prompt injection 3 lớp, ưu tiên đặt máy chủ và LLM tại Việt Nam.
- **Căn cứ pháp lý tham chiếu** *(mang tính định hướng, không thay thế tư vấn pháp lý)*: Luật Bảo vệ dữ liệu cá nhân 2025; Luật An ninh mạng 2018 và Nghị định 53/2022; Luật An toàn thông tin mạng 2015 và Nghị định 85/2016; Hiến pháp 2013 Điều 21; Bộ luật Hình sự Điều 159.

## Nguồn mở kế thừa

FamilyShield kế thừa có chọn lọc từ **PhishFinder** (MIT, commit `24e323b`) và **dundun-anti-scam** (MIT, commit `b00bf89`). Xem chi tiết giấy phép và phạm vi thay đổi tại [NOTICE.md](NOTICE.md).

## Hạn chế hiện tại

- **iOS chưa hỗ trợ**: hiện mới phát triển ứng dụng cho nền tảng Android.
- **Giới hạn Zalo/Messenger và ảnh**: Zalo/Messenger chỉ đọc được phần xem trước thông báo hệ thống; ảnh phải chia sẻ thủ công vào ứng dụng.
- **Nguồn kịch bản**: thư viện kịch bản cần bổ sung thêm các link nguồn chính thống.
- **Chưa build/kiểm thử trên thiết bị thật**: ứng dụng Android chưa được build bằng Gradle hay kiểm thử trên máy thật/emulator do môi trường phát triển thiếu Android SDK và mạng.

### Việc còn tồn đọng (từ review độc lập của Codex)
- Refresh token chưa phát hiện dùng lại (reuse detection) để thu hồi cả chuỗi token.
- CSDL chỉ số báo cáo trên máy chủ chỉ lưu dạng băm HMAC, chưa mã hóa toàn bộ tệp DB.
- Certificate pinning đã có chỗ cấu hình nhưng chưa bắt buộc ở bản release (cần điền pin khi triển khai thật).
- App Android chưa được build/chạy thử: máy phát triển chưa có Android SDK.
