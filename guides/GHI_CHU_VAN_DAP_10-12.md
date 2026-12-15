# Ghi chú buổi vấn đáp Lab 02 (10/12/2026)

Nguồn: bản ghi màn hình Discord "Vấn đáp Lab 01" ngày 10/12/2026, dài 27 phút, giảng viên Dien Tran chia sẻ màn hình, vừa giải thích đề vừa ghi chú vào một cửa sổ notes. Tệp video không nằm trong kho (đã bỏ qua trong `.gitignore`).

**Độ tin cậy:** đây là bản tóm tắt từ bản chép lời tự động (Whisper `small`) đối chiếu với đề `Lab02.pdf` và ba khung hình ghi chú. Mô hình nghe sai nhiều thuật ngữ nên những chỗ nào quan trọng, hãy nghe lại đoạn video tương ứng hoặc hỏi lại giảng viên. Đoạn 14:07–16:56 gần như không có chữ (có vẻ là sinh viên hỏi qua mic nhưng không được lặp lại), nên **chưa biết nội dung câu hỏi và trả lời ở đó**.

## Giảng viên nói gì

### Mã hóa phía client

- Dùng mã hóa đối xứng AES: `Enc(k, doc) → C`, `Dec(k, C) → doc`.
- Dùng thư viện có sẵn của C++, Rust hoặc Go.
- Phải tự tìm hiểu các mode của AES và chọn mode phù hợp. Giảng viên nhắc đến CBC (chuỗi block), CTR (counter) và có thể cả ECB; ông nói AES thực chất chỉ là một block cipher, các mode là cách dùng nó.
- Tài liệu tham khảo: *The Joy of Cryptography*, chương 8 (mục 8.5) và có thể cả chương 9. Chương 8 nói về block cipher và khái niệm an toàn chosen-plaintext attack. Chỉ là tài liệu tham khảo, dùng nguồn khác cũng được.
- Ông khuyên đọc cuốn này nếu muốn theo ngành an toàn thông tin hoặc mật mã.

### Xác thực người dùng

- Đăng nhập bằng Gmail hoặc username/password.
- Đăng nhập xong thì server cấp token (JWT) cho các lần truy cập sau.
- Mỗi API của server (đăng ký, đăng nhập, tải lên…) chỉ thực hiện khi request mang token hợp lệ do server cấp: đó là phần phân quyền.
- Mật khẩu phải được hash trước khi lưu vào cơ sở dữ liệu, **thêm salt** (chuỗi ngẫu nhiên thêm vào trước khi hash) để hai người dùng cùng mật khẩu không ra cùng hash.

### Mã hóa đầu-cuối (E2E)

- Ví dụ giảng viên đưa ra: Alice và Bob cùng dùng một server. Alice gửi cho Bob một file đã mã hóa bằng `Enc(k, doc)`, hai người chia sẻ `k` (shared secret), và **server không đọc được bản rõ**.
- Phần này do nhóm tự thiết kế. Có thể tìm hiểu E2E của Signal Protocol hoặc Telegram (trong đó server Telegram không đọc được tin nhắn).
- Có thể dùng Diffie-Hellman do thư viện cung cấp, hoặc tự cài như Lab 01.

### Giới hạn thời gian truy cập

- Ví dụ: Alice chia sẻ cho Bob một tài liệu mà Bob chỉ được đọc trong một khoảng thời gian; hết hạn thì Bob không đọc được nữa.
- Quyền truy cập được giới hạn bằng **metadata** đi kèm tài liệu (hạn thời gian, số lượt truy cập, v.v.), do **server** thực thi.
- Giảng viên nhắc có hệ mật mã cho phép ép hạn thời gian bằng toán học (sau hạn thì không giải mã được nữa), nhưng bài này để server kiểm tra metadata là đơn giản hơn: server giữ metadata gắn với file mã hóa của Alice, và kiểm tra mỗi lần Bob truy cập.

### Phạm vi và cách chấm

- Giao diện (GUI) quan trọng nhưng "có thì tốt". Bài tập tập trung vào chức năng mã hóa, xác thực và chia sẻ dữ liệu; không yêu cầu GUI hay CLI cụ thể.
- Ngôn ngữ: C++, Rust hoặc Go đều được. Giảng viên nói C++ vẫn được (đoạn giải thích lý do bị nghe không rõ), và Rust hoặc Go cũng được, "học thử cái mới".
- Được dùng thư viện mã hóa chuẩn và phổ biến (AES, Diffie-Hellman…).
- Nhóm tối đa 4 người. Giờ giảng viên cho **tự chia nhóm, không có nhóm thì làm một mình cũng được**, hoặc nhờ ông ghép nhóm.
- Cách chấm giống đồ án 1: sinh viên **demo và giảng viên đặt câu hỏi** về ứng dụng đã cài đặt.

## So với đề PDF

Không có gì mâu thuẫn. Hai điểm đáng nhớ:

1. Giảng viên nói rõ làm một người cũng được, trong khi đề chỉ ghi "tối đa 4".
2. Có vấn đáp lúc demo, nên cả nhóm cần hiểu từng thư viện và lựa chọn thiết kế, không chỉ chạy được.

## Những điều giảng viên không nói nhưng nhóm phải tự quyết

- Cách giữ khóa ghi chú khi chia sẻ bằng link mà server vẫn không đọc được (xem [TongQuan_DoAn.md](../TongQuan_DoAn.md), mục 3).
- Cách chống man-in-the-middle trong trao đổi khóa.
- Có cần yêu cầu đăng nhập khi mở link hay không.
