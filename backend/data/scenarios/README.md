# Thư viện kịch bản lừa đảo (`backend/data/scenarios/`)

Thư mục này lưu các kịch bản lừa đảo phổ biến tại Việt Nam dùng cho bộ truy xuất TF-IDF/BM25 và ngữ cảnh phân tích của FamilyShield (xem mục 5 của `docs/ARCHITECTURE.md`).

## 1. Schema YAML

Mỗi kịch bản lưu trong một tệp `<id>.yaml` theo đúng cấu trúc sau:

```yaml
id: ten_kich_ban                # snake_case, trùng với tên tệp
name_vi: "Tên kịch bản tiếng Việt có dấu"
targets:
  - "nhóm đối tượng dễ bị nhắm tới"
steps:                          # 3–5 bước diễn biến thủ đoạn
  - "Bước kẻ gian thực hiện..."
typical_phrases:                # 3–5 câu nói đặc trưng (tự viết lại)
  - "Câu mẫu kẻ gian thường dùng..."
keywords:                       # 8–15 cụm từ chữ thường, KHÔNG DẤU
  - "tu khoa khong dau"
red_flags:                      # 3–5 dấu hiệu nhận biết
  - "Dấu hiệu bất thường..."
next_steps:                     # 2–3 diễn biến kẻ gian thường làm tiếp
  - "Hành động tiếp theo của kẻ gian..."
advice:                         # 2–3 lời khuyên ngắn gọn, hành động cụ thể
  - "Cách xử lý an toàn..."
sources:                        # Nguồn tham chiếu chính thống
  - title: "Tên khuyến cáo hoặc tài liệu tham chiếu"
    url: ""                     # Chỉ điền URL thật đã kiểm chứng; để rỗng nếu chưa có
    date: ""                    # YYYY-MM-DD hoặc để rỗng nếu chưa xác định
```

## 2. Quy tắc thêm hoặc cập nhật kịch bản mới

1. **Nguồn chính thống**: Chỉ tổng hợp từ thông báo, khuyến cáo của Bộ Công an, công an các tỉnh/thành phố, Cục An toàn thông tin, Ngân hàng Nhà nước hoặc các ngân hàng, tổ chức chính thống.
2. **Tự tóm tắt bằng lời của đội**: Mô tả lại thủ đoạn, câu mẫu và lời khuyên bằng ngôn ngữ ngắn gọn, dễ hiểu với người cao tuổi; không sao chép nguyên văn bài báo hay văn bản gốc.
3. **Ghi nguồn trung thực**: Luôn điền mục `sources`. Tuyệt đối không bịa đặt đường link (`url`) hoặc ngày đăng (`date`); nếu chưa kiểm chứng được đường dẫn chính xác thì để `url: ""` và ghi chú `(cần bổ sung link)` ở `title`.
4. **Kiểm tra định dạng**:
   - Đảm bảo YAML hợp lệ (bọc chuỗi trong dấu ngoặc kép `"..."`, nhất là khi chuỗi có dấu hai chấm).
   - Mọi phần tử trong `keywords` phải là chữ thường, không dấu tiếng Việt để khớp với bộ tìm kiếm sau khi bỏ dấu.
   - Không đưa dữ liệu cá nhân thật (số điện thoại, số tài khoản, tên nạn nhân thật) vào tệp kịch bản.

## 3. Lưu ý bản quyền

- Nội dung trong các tệp YAML là bản tóm tắt kiến thức phòng chống lừa đảo do đội dự án tự biên soạn lại phục vụ cảnh báo cộng đồng, không sao chép nguyên văn bài viết từ báo chí hay nguồn bên thứ ba.
- Các nguồn tham chiếu chính thống được ghi nhận rõ trong trường `sources` để tiện đối chiếu và cập nhật.
