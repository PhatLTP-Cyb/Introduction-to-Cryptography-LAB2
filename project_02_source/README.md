# project_02_source

Mã nguồn Rust của Lab 02. Hướng dẫn chung, phân công và thiết kế nằm ở thư mục cha: [README](../README.md), [PhanCongCongViec.md](../PhanCongCongViec.md), [TongQuan_DoAn.md](../TongQuan_DoAn.md).

## Lệnh

```powershell
cargo build
cargo test -- --nocapture
$env:NOTES_STRICT=1; cargo test          # trước khi nộp: không được còn CHUA CAI
```

## Cách đọc khung

- Mỗi hàm chưa cài có chú thích `///` mô tả hợp đồng (đầu vào, đầu ra, lỗi phải trả) và ghi chú `// TODO(NVx)`.
- Hàm chưa cài kết thúc bằng `not_implemented!("tên hàm")`. Xóa dòng này khi cài.
- Đầu mỗi tệp có `#![allow(unused_variables)] // TODO(NVx)`. Xóa dòng này khi tệp xong hết hàm để trình dịch lại báo biến thừa. Bản nộp phải dịch không cảnh báo.
- Test nằm ở `../project_02_test/`, được khai báo trong `Cargo.toml` để giữ đúng cấu trúc nộp bài của đề.

## Nguyên tắc khi cài

- **Không tự viết thuật toán mã hóa.** Chỉ ghép các crate đã khai báo trong `Cargo.toml`. Đọc tài liệu crate trước khi dùng: dùng sai thì mất an toàn dù thuật toán đúng.
- Thời gian truyền vào hàm qua tham số `now` thay vì gọi đồng hồ bên trong, để test được trường hợp hết hạn.
- Khóa là `Key = [u8; 32]`. Xóa khóa bằng `zeroize` khi không còn dùng.
- Server đọc bí mật từ biến môi trường `NOTES_PEPPER`, `NOTES_JWT_SECRET`. Không đưa vào mã nguồn.
- Không `unwrap()` dữ liệu đến từ ngoài (HTTP, URL, blob) trong mã chạy thật: dữ liệu xấu phải ra `Err`, không được làm server sập.
