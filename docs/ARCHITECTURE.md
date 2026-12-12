# FamilyShield: Kiến trúc và hợp đồng giữa các thành phần

> Tài liệu này là **nguồn sự thật duy nhất** cho mọi thành phần (backend, Android, dữ liệu).
> Không thành phần nào được tự đổi schema; mọi thay đổi phải sửa tài liệu này trước.

## 1. Mục tiêu sản phẩm
App Android giúp người dùng (đặc biệt người cao tuổi) phát hiện tin nhắn lừa đảo:
- Thu nhận tin nhắn **SMS** (quyền hệ thống), **thông báo Zalo/Messenger** (NotificationListener, chỉ phần chữ xem trước) và **ảnh người dùng tự chia sẻ** vào app.
- Kiểm tra **cả tin từ người thân** vì tài khoản người thân có thể bị hack.
- Hiển thị **nhãn cảnh báo ngay trên tin nhắn** trong "Hộp thư an toàn" của app và thông báo nổi.
- Lưu tin nhắn **mã hóa trên máy**; máy chủ **không lưu nội dung**.

Không làm (cấm): xin tài khoản Zalo/Facebook của người dùng; dùng AccessibilityService để đọc hay vẽ đè lên app khác; ghi âm cuộc gọi; gửi OTP ra khỏi máy.

## 2. Luồng xử lý
```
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

## 3. API backend (FastAPI, đặt máy chủ tại Việt Nam)
Mọi request (trừ `/v1/health`, `/v1/auth/*`) cần header `Authorization: Bearer <access_token>`.

| Method | Path | Mô tả |
|---|---|---|
| GET | `/v1/health` | `{"status":"ok"}` |
| POST | `/v1/auth/request-otp` | `{"phone":"0912345678"}` → `{"request_id":"..."}` (bản demo: OTP in ra log máy chủ, không gửi SMS thật) |
| POST | `/v1/auth/verify-otp` | `{"request_id","otp","device_id"}` → `{"access_token","refresh_token","expires_in"}` |
| POST | `/v1/auth/refresh` | `{"refresh_token"}` → token mới |
| POST | `/v1/analyze` | `AnalyzeRequest` → `Verdict` |
| POST | `/v1/report` | `{"indicators":[{"type":"phone|url|account","value":"..."}],"scenario_id":"..."}` → `{"accepted":n}` |

### AnalyzeRequest
```json
{
  "event_id": "uuid",
  "source": "sms|zalo|messenger|shared_image|shared_text",
  "sender": "0912345678 | VCB | Tên hiển thị",
  "sender_type": "phone|brandname|display_name|unknown",
  "sender_in_contacts": false,
  "text_masked": "nội dung đã che [OTP] [CCCD] [SO_THE]",
  "image_base64": null,
  "contact_signals": {
    "style_deviation": 0.0,
    "unusual_hour": false,
    "account_name_mismatch": false,
    "refuses_call": false
  },
  "received_at": "ISO8601"
}
```
- `image_base64`: chỉ có khi `source=shared_image`; tối đa 4 MB sau khi nén; **không lưu**.
- `contact_signals`: do app tính **trên máy** khi `sender_in_contacts=true`.

### Verdict
```json
{
  "event_id": "uuid",
  "level": "RED|YELLOW|GREEN",
  "score": 0,
  "scenario_id": "bank_impersonation",
  "scenario_vi": "Giả danh ngân hàng",
  "hacked_contact_suspected": false,
  "reasons": ["tối đa 3, tiếng Việt dễ hiểu"],
  "next_steps_predicted": ["kẻ gian thường làm gì tiếp theo, tối đa 2"],
  "advice": ["tối đa 3"],
  "evidence": [{"type":"url|phone|account","value":"...","finding":"..."}],
  "sources": [{"title":"...","url":"..."}],
  "unavailable_checks": [],
  "analyzed_by": "rules|rules+llm"
}
```

## 4. Chấm điểm (backend `risk_scorer`)
1. **Luật cứng → RED, score 100**: link trong danh sách đen hoặc PhishFinder `dangerous` có `check_lookalike`; đòi OTP/mật khẩu; giả cơ quan nhà nước + đòi tiền; phát hiện prompt injection; người thân + đòi tiền + `account_name_mismatch`.
2. Còn lại: `score = 0.35*url + 0.40*scenario_llm + 0.15*reports_db + 0.10*contact_signals`; nhánh thiếu dữ liệu thì chia lại trọng số.
3. Ngưỡng (cấu hình được): 0–30 GREEN, 31–65 YELLOW, 66–100 RED.
4. Guardrail (từ dundun): có tín hiệu nguy cơ hoặc injection → **không bao giờ GREEN**; LLM lỗi/timeout → tối thiểu YELLOW.

## 4b. Câu hỏi xác minh động (follow-up questions)
Sau khi chấm điểm, hệ thống sinh **0–3 câu hỏi** dành riêng cho nội dung tin nhắn đó để người dùng tự xác minh; câu trả lời được dùng để chấm lại.

### Nguồn câu hỏi
1. **Bộ sinh câu hỏi theo nội dung** (`backend/app/pipeline/questions.py`, port sang Android `domain/QuestionEngine.kt`): trích thực thể từ tin nhắn (tên người gửi, số tiền, số tài khoản + tên chủ tài khoản, tên miền trong link, thương hiệu được nhắc tới, cơ quan được nhắc tới, mã đơn hàng...) rồi chọn các câu hỏi **liên quan đến tín hiệu thực sự có trong tin** và điền thực thể vào câu hỏi. Không có tín hiệu tương ứng thì không hỏi.
2. **LLM** (khi được cấu hình): được yêu cầu đề xuất thêm câu hỏi trong JSON; câu hỏi của LLM phải qua bộ lọc an toàn (mục dưới).

### Schema (thêm vào `Verdict`)
```json
"questions": [{
  "id": "call_verify",                      // ổn định theo nội dung: cùng tin nhắn -> cùng id
  "text": "Bạn đã gọi cho Nam bằng số điện thoại quen thuộc để hỏi lại chưa?",
  "why": "Tài khoản người quen bị hack là chiêu phổ biến nhất hiện nay",
  "options": [
    {"id": "confirmed", "label": "Đã gọi, đúng là Nam nhờ", "risk_delta": -35, "sets": ["verified_legit"]},
    {"id": "denied",    "label": "Đã gọi, Nam nói không hề nhắn", "risk_delta": 60, "sets": ["hacked_contact"]},
    {"id": "unknown",   "label": "Chưa gọi / không gọi được", "risk_delta": 10, "sets": []}
  ]
}],
"answered": 0
```
`AnalyzeRequest` và `/demo/analyze` nhận thêm `"answers": [{"question_id","option_id","risk_delta","sets"}]`: client gửi lại **nguyên văn** option đã chọn cùng nội dung tin nhắn (máy chủ **không lưu** tin nhắn hay câu hỏi giữa hai lần gọi — stateless).

### Chấm lại
- `score_mới = clamp(score_gốc + Σ risk_delta, 0, 100)`; mỗi `risk_delta` bị kẹp trong [-40, +60]; tổng phần giảm tối đa -50.
- **Luật cứng không bị câu trả lời ghi đè**: nếu tin đã RED do luật cứng (đòi OTP, link giả, giả công an đòi tiền, injection) thì mức thấp nhất sau khi trả lời vẫn là **YELLOW** — kẻ gian có thể "hướng dẫn" nạn nhân trả lời.
- `sets`: `hacked_contact` → RED + `hacked_contact_suspected=true`; `money_sent` → RED + lời khuyên khẩn cấp đặt đầu (gọi ngay tổng đài ngân hàng yêu cầu phong tỏa giao dịch, báo công an 113, bấm Lưu bằng chứng); `verified_legit` → chỉ có tác dụng qua `risk_delta`. Flag lạ bị bỏ qua.
- Câu đã trả lời không hỏi lại; tối đa 3 câu mới mỗi lượt; `reasons` thêm 1 dòng tóm tắt câu trả lời có tác động lớn nhất.

### Khi nào hỏi
- GREEN chắc chắn (không tín hiệu nào): không hỏi.
- YELLOW: luôn hỏi (đây là vùng không chắc chắn).
- RED: hỏi câu "Bạn đã lỡ chuyển tiền / cung cấp mã / bấm link chưa?" (để kích hoạt hướng dẫn khẩn cấp) + câu xác minh liên quan.

### An toàn cho câu hỏi do LLM sinh
Loại bỏ câu hỏi/option nếu: chứa link, số điện thoại, số tài khoản; yêu cầu người dùng **nhập/gửi** OTP, mật khẩu, số thẻ, CCCD; dài quá 160 ký tự; `risk_delta` ngoài khoảng cho phép (bị kẹp). Câu hỏi là **câu hỏi có/không hoặc lựa chọn**, không có ô nhập tự do (không thu thập thêm dữ liệu cá nhân).

## 5. Thư viện kịch bản (`backend/data/scenarios/*.yaml`)
Mỗi file một kịch bản, tóm tắt **bằng lời của đội** từ nguồn chính thống (không chép nguyên văn bài báo):
```yaml
id: bank_impersonation
name_vi: Giả danh ngân hàng
targets: [người cao tuổi, mọi người]
steps: ["...bước kẻ gian làm..."]
typical_phrases: ["...câu nói đặc trưng (tự viết lại)..."]
keywords: ["khoa tai khoan", "xac thuc", "..."]   # dạng không dấu, chữ thường
red_flags: ["..."]
next_steps: ["...diễn biến tiếp theo..."]
advice: ["...", "..."]
sources: [{title: "...", url: "https://...", date: "YYYY-MM-DD"}]
```
Truy xuất: TF-IDF/BM25 trên tiếng Việt đã bỏ dấu (không cần GPU); top-3 đưa vào prompt LLM.

## 6. Bảo mật và tuân thủ
| Vị trí | Biện pháp |
|---|---|
| Đường truyền | HTTPS/TLS 1.3; app ghim chứng chỉ (certificate pinning) khi triển khai |
| Trên máy | Room + SQLCipher, khóa bọc bởi Android Keystore; mở app bằng sinh trắc học; tự xóa sau 90 ngày |
| Máy chủ | Không lưu nội dung tin nhắn/ảnh; chỉ lưu chỉ số kẻ gian đã băm (SHA-256 + pepper) và số lượt báo cáo; mã hóa AES-256-GCM khi lưu; khóa từ biến môi trường/KMS |
| Xác thực | OTP qua SĐT (demo in log); JWT access 15 phút + refresh 30 ngày; OTP và refresh token lưu dạng băm; giới hạn tần suất |
| AI | Che PII trước khi gửi LLM; chống prompt injection 3 lớp; ưu tiên LLM đặt tại VN; nếu dùng API nước ngoài phải có hồ sơ chuyển dữ liệu ra nước ngoài |
| Nhật ký | Chỉ ghi event_id, level, scenario_id, thời gian; không ghi nội dung, không ghi SĐT dạng rõ |

Căn cứ pháp lý tham chiếu (định hướng, không thay tư vấn pháp lý): Luật Bảo vệ dữ liệu cá nhân 2025; Luật An ninh mạng 2018 và Nghị định 53/2022 (lưu trữ dữ liệu tại VN); Luật An toàn thông tin mạng 2015 và Nghị định 85/2016 (cấp độ hệ thống); Hiến pháp 2013 Điều 21; Bộ luật Hình sự Điều 159.

## 7. Nguồn mở kế thừa
- `backend/third_party/phishfinder/`: PhishFinder (MIT), commit `24e323b`; chỉ sửa đường dẫn import và thư mục data.
- `backend/third_party/dundun/`: dundun-anti-scam (MIT), commit `b00bf89`; `ai_engine_original.py` chỉ để tham chiếu, logic được port sang `backend/app/guard/`.
