# Lab 02: Ứng dụng chia sẻ ghi chú bảo mật

Đồ án môn Nhập môn Mã hóa – Mật mã, Khoa Công nghệ Thông tin, Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM.

Hệ thống client–server nhỏ để lưu và chia sẻ ghi chú, viết bằng **Rust**:

- Ghi chú được mã hóa ngay trên máy người dùng bằng AES-256-GCM, mỗi ghi chú một khóa riêng. Server chỉ thấy dữ liệu đã mã hóa.
- Đăng ký, đăng nhập: mật khẩu băm bằng Argon2id kèm salt và pepper; phiên làm việc dùng JWT.
- Chia sẻ qua link tạm thời có hạn dùng, giới hạn số lượt xem và thu hồi được; server là bên thực thi các giới hạn này. Khóa giải mã nằm sau dấu `#` của link nên không bao giờ gửi lên server.
- Chia sẻ đầu-cuối giữa hai người dùng bằng trao đổi khóa X25519; khóa phiên bị xóa khỏi bộ nhớ sau khi dùng.

## Nhóm 15

| MSSV | Họ và tên |
|---|---|
| 24120029 | Võ Văn Cường |
| 24120100 | Tô Tuệ Nghi |
| 24120113 | Trần Hoàng Nhi |
| 24120115 | Lê Tấn Phát (nhóm trưởng) |

## Tiến độ

Đang phát triển. Hạn nộp 30/12/2026, hạn hoàn thành nội bộ 28/12/2026. Đã xong phần mã (mã hóa lõi, xác thực, server, link tạm thời, chia sẻ đầu-cuối, client); còn kiểm thử tổng, đóng gói và báo cáo. Phân công và kế hoạch chi tiết xem [PhanCongCongViec.md](PhanCongCongViec.md).

## Cấu trúc kho

```text
.
├── README.md
├── Lab02.pdf                         Đề bài
├── TongQuan_DoAn.md                  Kiến trúc, các luồng, quyết định thiết kế, lỗi cần tránh
├── PhanCongCongViec.md               Nhiệm vụ, yêu cầu, danh sách hàm, kế hoạch, rủi ro
├── guides/
│   ├── GHI_CHU_VAN_DAP_10-12.md      Tóm tắt buổi vấn đáp ngày 10/12
│   └── QUY_TRINH_BAO_CAO.md          Quy trình demo và vấn đáp
├── project_02_source/                Mã nguồn Rust 
│   ├── Cargo.toml
│   └── src/
│       ├── crypto/                   NV1: AES-GCM, KDF, bọc khóa
│       ├── auth/                     NV2: Argon2id + pepper, JWT
│       ├── server/                   NV2: Service, Store, HTTP
│       ├── share/                    NV3: link tạm thời
│       ├── e2e/                      NV4: X25519 + HKDF, dấu vân tay
│       ├── client/                   NV5: lệnh dòng lệnh
│       ├── bin/                      server.rs, client.rs
│       ├── error.rs                  Lỗi dùng chung, kể cả "CHUA CAI"
│       └── lib.rs
├── project_02_test/                  Test (cargo gọi tới từ Cargo.toml)
├── project_02_report/                Nơi đặt PDF báo cáo khi xong
└── report-latex/                     Khung báo cáo LaTeX, mỗi mục một tệp
```

## Yêu cầu

| Công cụ | Yêu cầu |
|---|---|
| Rust | `rustc` và `cargo` bản 1.96.0 trở lên (cài bằng `rustup`); lần dịch đầu cần mạng để tải crate |
| MiKTeX hoặc TeX Live | Chỉ cần để dịch báo cáo; có thể thay bằng Overleaf |
| Git | Quản lý mã nguồn |

## Cách chạy

```powershell
cd project_02_source
cargo build                       # dịch, kỳ vọng không cảnh báo
cargo test                        # chạy test, hàm chưa cài in CHUA CAI và bỏ qua
cargo test -- --nocapture         # xem từng dòng CHUA CAI
cargo test --test crypto_test     # chỉ chạy một tệp test
$env:NOTES_STRICT=1; cargo test   # hàm chưa cài làm test đỏ (dùng trước khi nộp)
```

Trên Linux và macOS dùng `NOTES_STRICT=1 cargo test`.

| Trạng thái của test | Ý nghĩa |
|---|---|
| `ok` kèm dòng `CHUA CAI: <hàm>` | Hàm chưa cài, test bị bỏ qua |
| `ok` không có dòng `CHUA CAI` | Test thật sự chạy và đạt |
| `FAILED` | Hàm đã cài nhưng sai |

Chỉ tin test khi **không** còn dòng `CHUA CAI`. Một test `ok` mà còn `CHUA CAI` chưa kiểm tra gì cả.

## Chạy thử

Cần hai cửa sổ terminal trong `project_02_source`. Cửa sổ 1, server:

```powershell
$env:NOTES_PEPPER="doi-gia-tri-pepper-nay"; $env:NOTES_JWT_SECRET="doi-gia-tri-nay-dai-it-nhat-32-ky-tu"
cargo run --bin server -- 127.0.0.1:8080
```

Server từ chối chạy nếu thiếu `NOTES_PEPPER` (ít nhất 16 byte) hoặc `NOTES_JWT_SECRET` (ít nhất 32 byte). Dữ liệu ghi vào `server-data.json` trong thư mục hiện tại; đổi bằng biến `NOTES_DATA`. Định dạng API HTTP ghi ở đầu tệp `project_02_source/src/server/http.rs`.

Cửa sổ 2, client:

```powershell
cargo run --bin client -- register alice
cargo run --bin client -- login alice
cargo run --bin client -- upload ghichu.txt
cargo run --bin client -- list
cargo run --bin client -- share <note_id> --ttl 60 --views 2
cargo run --bin client -- open "<url>" ra.txt        # mở link; sau 60 giây phải bị từ chối
```

Chia sẻ đầu-cuối cho người dùng khác. Người nhận phải đăng ký và đăng nhập ít nhất một lần để có khóa. Mỗi người dùng một tệp phiên riêng qua biến `NOTES_SESSION`:

```powershell
$env:NOTES_SESSION="bob.session"
cargo run --bin client -- register bob
cargo run --bin client -- login bob                       # in dấu vân tay khóa của bob
$env:NOTES_SESSION="client.session"
cargo run --bin client -- send <note_id> --to bob         # so dấu vân tay rồi gõ c để gửi
$env:NOTES_SESSION="bob.session"
cargo run --bin client -- inbox                           # liệt kê, lấy envelope_id
cargo run --bin client -- inbox <envelope_id> tu-alice.txt
```

Kiểm tra quan trọng nhất: mở tệp dữ liệu của server và xác nhận **không thấy nội dung ghi chú**.

## Quy trình làm việc

Mỗi thành viên làm trên một nhánh riêng:

```powershell
git switch main
git pull
git switch -c <Ten>
```

Xong mỗi nhiệm vụ, đẩy nhánh và tạo một pull request. Người kiểm chéo đọc mã, chạy test rồi mới nhập vào `main`. Không đổi tên hoặc chữ ký các hàm `pub` khi chưa báo cả nhóm.

## Báo cáo

Khung LaTeX ở [report-latex/](report-latex/README.md). Dịch: `pdflatex`, `bibtex`, `pdflatex`, `pdflatex`. Đề cấm chèn mã nguồn vào báo cáo.

## Giới hạn

- Đây là bài tập học tập, không dùng cho hệ thống thật.
- Chưa có HTTPS: trên mạng thật, token và metadata bị nghe lén được.
- Diffie-Hellman thuần không xác thực nên có thể bị man-in-the-middle; dấu vân tay khóa chỉ giảm nhẹ.
