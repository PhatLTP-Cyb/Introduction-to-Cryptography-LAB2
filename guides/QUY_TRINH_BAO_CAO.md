# Quy trình demo và vấn đáp Lab 02

Theo buổi vấn đáp 10/12: sinh viên **demo ứng dụng, giảng viên đặt câu hỏi** về những gì đã cài, giống đồ án 1. Chưa biết hình thức (trực tiếp hay trực tuyến) và thứ tự trình bày; cập nhật khi có thông báo.

## 1. Người phụ trách

Chưa phân công; chờ nhóm bỏ phiếu (xem `PhanCongCongViec.md`).


## 2. Kịch bản demo gợi ý

Mỗi bước nói rõ **server thấy gì**, vì đó là điểm cốt lõi của đề.

1. Khởi động server; mở tệp dữ liệu của server (còn trống).
2. Đăng ký `alice`, `bob`. Mở tệp dữ liệu: chỉ có salt và hash Argon2id, không có mật khẩu.
3. Alice đăng nhập, tải lên một tệp. Mở tệp dữ liệu: nội dung là bản mã, không đọc được.
4. Alice tải về và giải mã: khớp tệp gốc. Sửa một byte trong blob của server rồi tải lại: bị phát hiện.
5. Alice tạo link 60 giây, 2 lượt. Chỉ ra khóa nằm sau dấu `#`. Mở link 2 lần được, lần 3 bị từ chối vì hết lượt. Tạo link khác, chờ hết hạn, bị từ chối.
6. Alice hủy một link đang còn hạn: không mở được nữa.
7. Alice gửi E2E cho Bob; Bob nhận và đọc. Hai người đối chiếu dấu vân tay khóa. Chỉ ra server chỉ giữ khóa công khai tạm và khóa đã bọc.
8. Chạy `NOTES_STRICT=1 cargo test`: báo cáo kết quả.

## 3. Câu hỏi giảng viên có thể hỏi (mỗi người chuẩn bị cho cả phần của người khác)

- Vì sao chọn AES-GCM mà không phải ECB hoặc CBC? Nonce được tạo thế nào, dùng lại thì sao?
- Vì sao mỗi ghi chú một khóa riêng? Khóa đó được cất ở đâu?
- Mật khẩu được lưu thế nào? Salt khác pepper ở chỗ nào, mỗi cái chống tấn công gì?
- Client gửi gì lên server khi đăng nhập? Vì sao không gửi mật khẩu?
- JWT chứa gì, ai ký, hết hạn thế nào? Điều gì xảy ra nếu token bị đánh cắp?
- Khóa giải mã trong link nằm ở đâu? Server có thấy không?
- Hạn dùng của link được thực thi ở đâu? Người nhận sửa đồng hồ máy thì sao?
- Khóa phiên Diffie-Hellman được tính thế nào, hủy lúc nào? Vì sao có HKDF?
- Server độc hại thay khóa công khai của Bob thì sao? (man-in-the-middle)
- Thư viện nào dùng cho việc gì? Làm sao biết thư viện đó đáng tin?
- Mất mật khẩu thì sao? Có khôi phục được ghi chú không?
