# Đánh giá mô hình phát hiện lừa đảo

Tích cực = hệ thống cảnh báo (🔴 hoặc 🟡). Dữ liệu kiểm thử **không dùng khi huấn luyện**.

| Bộ kiểm thử | Phương pháp | Precision | Recall (bắt được) | F1 | Báo nhầm (FPR) |
|---|---|---|---|---|---|
| SMS thật (HF test, 597 tin) | Chỉ luật | 42.7% | 50.0% | 46.1% | 24.1% |
| SMS thật (HF test, 597 tin) | Chỉ mô hình AI | 84.7% | 98.1% | 90.9% | 6.4% |
| SMS thật (HF test, 597 tin) | Luật + AI (hiện tại) | 82.0% | 98.1% | 89.3% | 7.7% |
| Chat tổng hợp (held-out, 208 tin) | Chỉ luật | 62.3% | 100.0% | 76.8% | 47.0% |
| Chat tổng hợp (held-out, 208 tin) | Chỉ mô hình AI | 94.5% | 94.5% | 94.5% | 4.3% |
| Chat tổng hợp (held-out, 208 tin) | Luật + AI (hiện tại) | 92.6% | 95.6% | 94.1% | 6.0% |

Mốc so sánh: hệ thống luật ban đầu (trước khi có mô hình) đo trên cùng bộ SMS thật: recall 65.8%, báo nhầm 68.6%.
Một số tin bị tính là 'báo nhầm' thực ra là lừa đảo bị gắn nhãn sai trong dữ liệu gốc (ví dụ link vletcombank.com).

Nguồn dữ liệu: `trannguyenthaituan/vietnamese_sms_dataset` (CC-BY-4.0) và `synthetic_chat.csv` do đội tự viết.
Lưu ý: bộ chat tổng hợp do đội tự viết nên con số trên bộ này chỉ mang tính tham khảo; con số đáng tin là trên SMS thật.