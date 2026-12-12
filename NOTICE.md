# NOTICE: Nguồn mở kế thừa

FamilyShield kế thừa có chọn lọc từ các dự án mã nguồn mở dưới đây. Giấy phép gốc được giữ nguyên trong thư mục tương ứng.

| Dự án | Giấy phép | Phiên bản | Vị trí trong repo | Đã thay đổi |
|---|---|---|---|---|
| [PhishFinder](https://github.com/DevVoid-echoi/PhishFinder) | MIT | commit `24e323b` | `backend/third_party/phishfinder/` | Sao chép `scorer.py`, `lookalike.py`, `heuristics.py`, `lists.py`, `parser.py` và `data/` (brands, weights, blacklist, public suffix list). Chỉ sửa import (`from app.` → `from .`) và đường dẫn thư mục `data`. Không dùng các module tải trang web |
| [dundun-anti-scam](https://github.com/Maxthonzx/dundun-anti-scam) | MIT | commit `b00bf89` | `backend/third_party/dundun/` | `ai_engine_original.py` giữ nguyên để tham chiếu. Ý tưởng chống prompt injection 3 lớp và guardrail được viết lại (port) sang tiếng Việt trong `backend/app/guard/` |

## Phần do đội tự phát triển
- Kiến trúc tổng thể và hợp đồng API (`docs/ARCHITECTURE.md`)
- Backend FastAPI: xác thực OTP/JWT, mã hóa, che dữ liệu cá nhân, so khớp kịch bản (BM25), chấm điểm rủi ro, phát hiện tài khoản người thân bị chiếm
- Thư viện kịch bản lừa đảo tiếng Việt (`backend/data/scenarios/`)
- Ứng dụng Android (`android/`)

## Dữ liệu huấn luyện
| Bộ dữ liệu | Giấy phép | Vị trí | Ghi chú |
|---|---|---|---|
| [Quality-Assured Vietnamese SMS Phishing Dataset](https://huggingface.co/datasets/trannguyenthaituan/vietnamese_sms_dataset), tác giả Trần Nguyễn Thái Tuấn, Lê Hoàng Khang, Nguyễn Minh Tài, Nguyễn Văn Thắng, Mai Hoàng Đỉnh | CC BY 4.0 | `backend/data/ml/hf_vn_sms_train.csv`, `hf_vn_sms_test.csv` | Giữ nguyên nội dung, chỉ đổi tên file |
| `backend/data/ml/synthetic_chat.csv` | Do đội tự viết | | 1.040 tin chat tổng hợp theo 14 kịch bản và tin sinh hoạt bình thường |
