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
