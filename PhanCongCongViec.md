# Phân chia công việc Lab 02

Đồ án: Ứng dụng chia sẻ ghi chú bảo mật · Môn Nhập môn Mã hóa – Mật mã, FIT-HCMUS

Tổng quan thiết kế: [TongQuan_DoAn.md](TongQuan_DoAn.md) · Khung mã: [project_02_source](project_02_source/README.md) · Ghi chú buổi vấn đáp: [guides/GHI_CHU_VAN_DAP_10-12.md](guides/GHI_CHU_VAN_DAP_10-12.md)

> **Hạn nộp: 30/12/2026** (còn 14 ngày tính từ 16/12/2026). Nhóm tự đặt hạn nội bộ **28/12/2026** để còn 2 ngày dự phòng.

> **Bản nháp do nhóm trưởng soạn, cần cả nhóm xác nhận.** Chỗ nào còn `(?)` là chưa chốt. Phân công, ngôn ngữ và thư viện đều đổi được; mục 12 liệt kê các quyết định cần họp.

## 1. Thông tin nhóm

**Nhóm 15 (?)**: giữ nguyên nhóm Lab 01, đề cho phép tối đa 4 người.

| STT | MSSV | Họ và tên |
|---|---|---|
| 1 | 24120029 | Võ Văn Cường |
| 2 | 24120100 | Tô Tuệ Nghi |
| 3 | 24120113 | Trần Hoàng Nhi |
| 4 | 24120115 | Lê Tấn Phát |

Nhóm trưởng: Lê Tấn Phát

Thắc mắc về đồ án gửi đến địa chỉ trong đề: dientran0901@gmail.com (đề ghi "cả hai email" nhưng chỉ in một địa chỉ).

## 2. Cách làm giống Lab 01

| Lab 01 | Lab 02 |
|---|---|
| `PhanCongCongViec.md` có bảng NV1–NV7, mỗi nhiệm vụ một người, một người kiểm chéo | Giữ nguyên cách này (mục 3) |
| Khung mã có hàm `TODO` in `CHUA CAI: <tên hàm>` | Giữ nguyên: hàm trả `Error::NotImplemented`, test in `CHUA CAI` |
| `mingw32-make test` báo `DAT`/`SAI`/`CHUA CAI` | `cargo test` cho kết quả tương tự (mục 4) |
| Mỗi người một nhánh, mỗi nhiệm vụ một pull request, người kiểm chéo duyệt rồi mới nhập | Giữ nguyên (mục 8) |
| `report-latex/` có mỗi mục một tệp, người viết gắn thẻ `% TODO(<Tên>)` | Giữ nguyên, tệp mục theo đúng 6 mục của đề 2.2 |
| Số liệu trong báo cáo lấy từ lần chạy thật | Giữ nguyên |

Khác với Lab 01: có thêm **server** chạy thật (HTTP), nên có thêm nhiệm vụ viết client dòng lệnh và ghép client với server.

## 3. Bảng nhiệm vụ và yêu cầu đạt được

Đường dẫn tính từ `project_02_source/`. Danh sách hàm của từng nhiệm vụ ở mục 4.

| Mã | Nhiệm vụ | Phụ trách (?) | Kiểm tra chéo | Phụ thuộc | Hạn (tạm) | Sản phẩm đầu ra | Yêu cầu đạt được |
|---|---|---|---|---|---|---|---|
| NV1 | Mã hóa lõi ở client | Trần Hoàng Nhi | Võ Văn Cường | Không | 18/12 | `src/crypto/*.rs` | - Cài đủ 7 hàm ở mục 4.1<br>- AES-256-GCM, nonce ngẫu nhiên mới mỗi lần, mỗi ghi chú một khóa riêng<br>- Dẫn xuất `login_secret` và `master_key` độc lập từ mật khẩu<br>- Sai khóa, sai AAD, sửa một byte bất kỳ đều bị phát hiện<br>- `cargo test --test crypto_test` báo hết `ok`, không còn `CHUA CAI` |
| NV2 | Xác thực và server | Võ Văn Cường | Lê Tấn Phát | NV1 (kdf) | 23/12 | `src/auth/*.rs`, `src/server/*.rs`<br>`src/bin/server.rs` | - Cài đủ 18 hàm ở mục 4.2<br>- Mật khẩu lưu bằng Argon2id + salt riêng + pepper; server không bao giờ nhận mật khẩu gốc<br>- JWT sống ngắn, từ chối token sửa, hết hạn, `alg: none`<br>- Sai tên và sai mật khẩu báo cùng một lỗi<br>- Pepper và khóa JWT đọc từ biến môi trường, không nằm trong mã nguồn<br>- `cargo test --test auth_test` đạt hết |
| NV3 | Link tạm thời | Tô Tuệ Nghi | Trần Hoàng Nhi | NV1 | 21/12 | `src/share/mod.rs`<br>API chia sẻ trong `server/http.rs` (nối với NV2) | - Cài đủ 4 hàm ở mục 4.3<br>- Khóa ghi chú nằm sau dấu `#` của URL, không bao giờ gửi lên server<br>- Server thực thi hạn dùng, số lượt, thu hồi; xóa dữ liệu hết hạn tự động<br>- `cargo test --test share_test` đạt hết |
| NV4 | Mã hóa đầu-cuối | Trần Hoàng Nhi (đề xuất) | Tô Tuệ Nghi | NV1 | 23/12 | `src/e2e/mod.rs`<br>API khóa/phong bì trong `server/http.rs` | - Cài đủ 3 hàm ở mục 4.4<br>- X25519 + HKDF, khóa phiên khác nhau cho mỗi lần chia sẻ<br>- Từ chối khóa công khai bậc thấp<br>- Khóa tạm và khóa phiên bị xóa khỏi bộ nhớ sau khi dùng<br>- Có dấu vân tay khóa để chống man-in-the-middle<br>- `cargo test --test e2e_test` đạt hết |
| NV5 | Client dòng lệnh và ghép hệ thống | Lê Tấn Phát (thành viên A) | Võ Văn Cường | NV1–NV4 | 25/12 | `src/client/mod.rs`<br>`src/bin/client.rs` | - Đủ các lệnh ở mục 4.5: đăng ký, đăng nhập, tải lên, liệt kê, tải về, chia sẻ, mở link, hủy chia sẻ, xóa, gửi E2E, hộp thư<br>- Mã hóa xảy ra trước khi dữ liệu rời máy: kiểm tra bằng cách xem tệp server lưu<br>- `master_key` không ghi ra đĩa<br>- Kịch bản chạy thử từ đầu đến cuối (README, mục "Chạy thử") chạy được |
| NV6 | Kiểm thử, đóng gói | Tô Tuệ Nghi (đề xuất) | Lê Tấn Phát | NV1–NV5 | 27/12 | `project_02_test/`<br>`<MSSV…>.zip` | - `NOTES_STRICT=1 cargo test` báo hết `ok`, không còn `CHUA CAI`<br>- Có thêm test tích hợp client–server (chạy server thật trên cổng ngẫu nhiên)<br>- `cargo build` không cảnh báo<br>- Dịch được từ tệp zip trên máy khác<br>- Tên và cấu trúc zip đúng đề, không kèm `target/` |
| NV7 | Báo cáo PDF | Lê Tấn Phát (thành viên A): ghép và biên tập; các thành viên khác viết mục của mình | Tô Tuệ Nghi | NV1–NV6 | 28/12 | PDF trong `project_02_report/` | - Đủ 6 mục của đề 2.2<br>- Có sơ đồ kiến trúc và sơ đồ luồng; **không chèn mã nguồn**<br>- Ghi tên và phiên bản mọi thư viện, công cụ<br>- Mọi số đo lấy từ lần chạy thật<br>- Có bảng mức độ đóng góp |

### Phân công theo người

| Thành viên | Làm | Kiểm tra chéo | Mục báo cáo |
|---|---|---|---|
| Lê Tấn Phát | NV5; NV7 (ghép và biên tập) | NV2, NV6 | 2 |
| Trần Hoàng Nhi | NV1; NV4 (đề xuất) | NV3 | 3 (đề xuất) |
| Võ Văn Cường | NV2 | NV1, NV5 | 1, 4 (đề xuất) |
| Tô Tuệ Nghi | NV3; NV6 (đề xuất) | NV4, NV7 | 5, 6 (đề xuất) |

NV1, NV2, NV3, NV5 và NV7 đã phân công. Chỗ ghi "(đề xuất)" và cột kiểm tra chéo chờ cả nhóm xác nhận.

## 4. Khung mã và danh sách hàm cần làm

Khung mã đã có sẵn trong `project_02_source/`. Mọi hàm dưới đây đã khai báo, dịch được (không cảnh báo) và có ghi chú `TODO`. Hàm chưa cài trả `Error::NotImplemented("<tên hàm>")`, test sẽ in `CHUA CAI: <tên hàm>` và bỏ qua, nên chạy test là biết còn thiếu hàm nào.

Cách làm một hàm:

1. Mở tệp của nhiệm vụ, tìm hàm và đọc ghi chú `TODO` cùng chú thích `///` phía trên.
2. Xóa dòng `not_implemented!(...)`, viết phần cài đặt.
3. Khi tệp xong hết hàm, xóa dòng `#![allow(unused_variables)]` ở đầu tệp, để trình dịch lại báo biến thừa.
4. Chạy `cargo test --test <tên>_test -- --nocapture` và xem kết quả.

Không đổi tên hoặc chữ ký các hàm `pub` khi chưa báo cả nhóm: test của nhiệm vụ khác đang gọi chúng. Nếu cần đổi thì sửa luôn test liên quan trong cùng pull request.

### 4.1. NV1: `src/crypto/`

| Xong | Hàm | Việc cần làm |
|---|---|---|
| ☑ | `aead::generate_note_key` | Khóa 256 bit từ bộ sinh ngẫu nhiên của hệ điều hành |
| ☑ | `aead::encrypt` | AES-256-GCM, nonce ngẫu nhiên 12 byte ghép trước bản mã; `aad` được xác thực |
| ☑ | `aead::decrypt` | Giải mã; blob ngắn, sai khóa, sai `aad`, bị sửa đều trả `Error::Crypto`, không panic |
| ☑ | `kdf::generate_salt` | Salt ngẫu nhiên 16 byte |
| ☑ | `kdf::derive_login_and_master` | Argon2id, rồi HKDF tách thành `login_secret` và `master_key` với hai nhãn khác nhau |
| ☑ | `keywrap::wrap_key` | Bọc khóa ghi chú, gắn `note_id` vào AAD |
| ☑ | `keywrap::unwrap_key` | Gỡ bọc; sai khóa hoặc sai `note_id` trả `Error::Crypto` |

### 4.2. NV2: `src/auth/`, `src/server/`

| Xong | Hàm | Việc cần làm |
|---|---|---|
| ☑ | `password::hash_password` | Argon2id, salt ngẫu nhiên mỗi lần, kết hợp pepper; trả chuỗi PHC |
| ☑ | `password::verify_password` | `Ok(true)` / `Ok(false)`; chuỗi PHC hỏng trả `Err`, không panic |
| ☑ | `jwt::issue_token` | Cấp JWT với `sub`, `exp = now + ttl` |
| ☑ | `jwt::verify_token` | Kiểm tra chữ ký và hạn theo `now` truyền vào; từ chối `alg: none` |
| ☑ | `Service::register` | Trùng tên → `Conflict`; tên hoặc secret rỗng → `Invalid` |
| ☑ | `Service::kdf_salt` | Trả salt thật; với tên không tồn tại trả salt giả cố định theo tên |
| ☑ | `Service::login` | Sai tên và sai mật khẩu cùng báo một lỗi `Auth` |
| ☑ | `Service::authenticate` | Kiểm tra token, trả tên người dùng |
| ☑ | `Store::put_note`, `get_note`, `list_notes`, `delete_note` | Kho ghi chú đã mã hóa (xóa ghi chú phải xóa luôn link chia sẻ) |
| ☑ | `Store::put_share`, `get_share_mut`, `list_shares`, `remove_share` | Kho bản ghi chia sẻ |
| ☑ | `Store::purge_expired` | Xóa bản ghi hết hạn, trả số bản ghi đã xóa |
| ☑ | `http::serve` | Bảng đường dẫn trong đầu tệp `server/http.rs`; mặc định chỉ nghe `127.0.0.1` |

### 4.3. NV3: `src/share/mod.rs`

| Xong | Hàm | Việc cần làm |
|---|---|---|
| ☑ | `new_share_token` | Token ngẫu nhiên 128 bit, base64url không đệm (22 ký tự) |
| ☑ | `build_url` | `base/s/<token>#<khóa base64url>` |
| ☑ | `parse_url` | Tách `(token, khóa)`; URL thiếu `#`, khóa sai độ dài, sai base64 → `Invalid` |
| ☑ | `check_access` | Thứ tự: thu hồi → hết hạn → hết lượt; chỉ tăng `views` khi thành công; `now == expires_at` là đã hết hạn |

NV3 cũng làm các đường dẫn chia sẻ trong `server/http.rs`: tạo link, hủy chia sẻ, mở link, và tác vụ dọn dữ liệu hết hạn định kỳ. Phối hợp với NV2 về cấu trúc `Store`.

### 4.4. NV4: `src/e2e/mod.rs`

| Xong | Hàm | Việc cần làm |
|---|---|---|
| ☑ | `generate_keypair` | Cặp khóa X25519 |
| ☑ | `derive_session_key` | DH rồi HKDF với `context` làm `info`; từ chối kết quả DH toàn 0 |
| ☑ | `fingerprint` | Dấu vân tay ổn định, in dạng hex nhóm 4 ký tự |

NV4 cũng làm các đường dẫn `/keys` và `/envelopes` trong `server/http.rs` và lệnh `send`, `inbox` phía client (phối hợp NV5).

### 4.5. NV5: `src/client/mod.rs`

| Xong | Việc cần làm |
|---|---|
| ☑ | Đọc tham số, tách lệnh con (danh sách lệnh ở đầu tệp `client/mod.rs`) |
| ☑ | `register`, `login`: lấy salt, dẫn xuất khóa, chỉ gửi `login_secret`; lưu token vào tệp phiên |
| ☑ | `upload`, `download`: mã hóa/giải mã ở client, bọc/gỡ bọc khóa bằng `master_key` |
| ☑ | `list`, `delete` |
| ☑ | `share`, `open`, `unshare` |
| ☑ | `send`, `inbox` (E2E), có in dấu vân tay để người dùng đối chiếu |
| ☑ | `master_key` chỉ nằm trong bộ nhớ, xóa bằng `zeroize` khi thoát |

Giao diện của đồ án là **CLI** (đã chốt, xem mục 12). Giao diện đồ họa hoặc web chỉ làm thêm khi mọi nhiệm vụ đã xong.

Vì `master_key` không ghi ra đĩa, mỗi lệnh phải nhập lại mật khẩu, hoặc client chạy kiểu tương tác (REPL). Chọn một cách và ghi vào báo cáo (mục 12).

### 4.6. NV6: `project_02_test/`, đóng gói

Bộ test mẫu đã có sẵn và đang chạy ở chế độ bỏ qua hàm chưa cài:

| Lệnh | Tác dụng |
|---|---|
| `cargo test` | Chạy mọi test; hàm chưa cài in `CHUA CAI` rồi bỏ qua |
| `cargo test -- --nocapture` | Xem từng dòng `CHUA CAI` |
| `NOTES_STRICT=1 cargo test` | Hàm chưa cài làm test đỏ; **dùng trước khi nộp** (PowerShell: `$env:NOTES_STRICT=1; cargo test`) |
| `cargo test --test crypto_test` | Chạy riêng một tệp test |

NV6 giữ test chạy đúng khi nhóm thêm mã, bổ sung test tích hợp client–server, và đóng gói.

## 5. Ràng buộc kỹ thuật và công cụ

### Ràng buộc kỹ thuật

| Ràng buộc | Nội dung | Nguồn |
|---|---|---|
| Ngôn ngữ | Chỉ C++, Rust hoặc Go; nhóm đã chốt **Rust** (16/12/2026) | Đề 1.3, mục 12 |
| Thư viện mã hóa | Dùng thư viện chuẩn, phổ biến; **không tự viết thuật toán mã hóa** | Đề 1.3 |
| Danh sách thư viện | Phải liệt kê trong báo cáo, kèm tên, phiên bản và lý do tin cậy | Đề 1.3, 2.2 |
| Khóa theo ghi chú | Mỗi ghi chú một khóa riêng | Đề, mục Client-side encryption |
| Server không đọc được | Server chỉ giữ dữ liệu đã mã hóa và metadata | Đề; buổi vấn đáp 10/12 |
| Mật khẩu | Hash + salt, có thể thêm pepper; phiên bằng token | Đề, mục User authentication |
| Link tạm thời | Hạn dùng; tùy chọn số lượt và yêu cầu đăng nhập | Đề 1.2 |
| Mã hóa đầu-cuối | Trao đổi khóa Diffie-Hellman, khóa phiên hủy sau khi dùng | Đề |
| Cấu trúc nộp | `project_02_source`, `project_02_report` (PDF), `project_02_test` | Đề 2.3 |
| Biên dịch | Phần nào không dịch được hoặc lỗi thì **không có điểm** | Đề 2.3 |
| Báo cáo | **Không chèn mã nguồn**; có sơ đồ thiết kế và sơ đồ luồng | Đề 2.2 |

### Công cụ

| Công cụ | Phiên bản trên máy dựng khung | Dùng để |
|---|---|---|
| Rust (`rustc`, `cargo`) | 1.96.0 | Dịch và chạy chương trình, test |
| MiKTeX (`pdflatex`, `bibtex`) | MiKTeX 26.2 (pdfTeX 4.26) | Dịch báo cáo LaTeX |
| Git | | Quản lý mã nguồn |

Mỗi người ghi lại phiên bản máy mình vào bảng này; báo cáo phải ghi phiên bản thật đã dùng.

### Thư viện (khai báo trong `project_02_source/Cargo.toml`)

| Crate | Phiên bản | Dùng cho | Việc phải kiểm tra cho báo cáo |
|---|---|---|---|
| `aes-gcm` | 0.11.1 | AES-256-GCM (NV1) | Ai duy trì, có kiểm toán độc lập không, cách dùng nonce đúng |
| `argon2` | 0.6.0 | Băm mật khẩu và dẫn xuất khóa (NV1, NV2) | Tham số khuyến nghị của OWASP so với tham số nhóm chọn |
| `hkdf`, `sha2` | 0.13.0, 0.11.3 | Tách khóa, khóa phiên, dấu vân tay (NV1, NV4) | Nhãn `info` riêng cho từng mục đích |
| `x25519-dalek` | 3.0.0 | Diffie-Hellman (NV4) | Có từ chối điểm bậc thấp không (tự kiểm tra bằng test) |
| `jsonwebtoken` | 12.0.0 (`rust_crypto`) | JWT (NV2) | Cố định thuật toán, không cho token tự chọn `alg` |
| `zeroize` | 1.9.2 | Xóa khóa khỏi bộ nhớ (NV1, NV4, NV5) | |
| `getrandom` | 0.4.4 | Ngẫu nhiên từ hệ điều hành | |
| `base64` | 0.23.1 | Mã hóa khóa và token trong URL | |
| `serde`, `serde_json` | 1.0.230, 1.0.157 | Định dạng gửi nhận và lưu trữ | |
| `httparse` | 1.10.1 | Phân tích dòng yêu cầu và header HTTP ở server; server tự đọc socket bằng `std::net` (NV2) | Thay `tiny_http` 0.12.0: thư viện này làm sập server khi client khai `Content-Length` rất lớn và không có thời gian chờ đọc (review PR #22). `httparse` là bộ phân tích của `hyper`, đã có sẵn trong `Cargo.lock` qua `ureq` |
| `ureq` | 3.6.0 (`default-features = false`) | Client HTTP đồng bộ (NV5) | Tắt TLS vì client chỉ gọi `http://`; nhờ vậy không kéo theo `aws-lc-sys` (cần trình biên dịch C, issue #20) |
| `rpassword` | 7.5.5 | Nhập mật khẩu không hiện ra màn hình (NV5) | |

Trước khi nộp, đối chiếu bảng này với `Cargo.lock`.

## 6. Phân công báo cáo

Sáu mục theo đề 2.2, mỗi mục một tệp trong `report-latex/sections/`. Quy ước và cách dịch ở [report-latex/README.md](report-latex/README.md).

| Mục theo đề 2.2 | Tệp | Người viết (?) |
|---|---|---|
| (Bìa, thông tin nhóm, bảng đóng góp) | `00-bia-nhom.tex` | Toàn nhóm |
| 1. Tổng quan ứng dụng | `01-tong-quan.tex` | Võ Văn Cường (đề xuất) |
| 2. Thiết kế và kiến trúc | `02-thiet-ke-kien-truc.tex` | Lê Tấn Phát (thành viên A) |
| 3. Chi tiết cài đặt | `03-chi-tiet-cai-dat.tex` | Trần Hoàng Nhi (đề xuất) |
| 4. Thách thức và giải pháp | `04-thach-thuc-giai-phap.tex` | Võ Văn Cường (đề xuất) |
| 5. Kiểm thử | `05-kiem-thu.tex` | Tô Tuệ Nghi (đề xuất) |
| 6. Cải tiến tương lai | `06-cai-tien-tuong-lai.tex` | Tô Tuệ Nghi (đề xuất) |

Báo cáo không chèn mã nguồn: dùng bảng, sơ đồ TikZ và lời văn. Các tệp mục đã có sẵn khung tiêu đề, danh sách ý cần viết và sơ đồ mẫu.

## 7. Kế hoạch theo mốc

Hạn nộp là **30/12/2026** (còn 14 ngày tính từ 16/12/2026). Nhóm tự đặt hạn nội bộ **28/12/2026**, chừa 2 ngày dự phòng.

| Thời gian | Công việc | Kết quả cần có |
|---|---|---|
| 16–17/12 | Họp, chốt mục 12, tạo kho Git riêng tư, mọi người chạy được `cargo test` | Mỗi người chạy được khung trên máy mình |
| 17–18/12 | NV1 (mã hóa lõi); NV3, NV4 viết phần hàm thuần | `crypto_test` đạt |
| 19–21/12 | NV3 hoàn thiện link; NV2 bắt đầu | `share_test` đạt |
| 20–23/12 | NV2 (xác thực, kho, server HTTP); NV4 (phong bì E2E) | `auth_test`, `e2e_test` đạt; đăng ký/đăng nhập qua HTTP |
| 24–25/12 | NV5 (client đủ lệnh); mỗi người nháp mục báo cáo của mình | Kịch bản chạy thử từ đầu đến cuối |
| 26–27/12 | NV6: test tích hợp, `NOTES_STRICT=1 cargo test`, sửa lỗi | Mọi test `ok`, không còn `CHUA CAI` |
| 27–28/12 | NV7: hoàn thiện báo cáo, đọc chéo, đóng gói zip | PDF hoàn chỉnh; zip đã giải nén thử |
| 29–30/12 | Dự phòng; **30/12 là hạn nộp** | Chỉ dùng khi có sự cố. **Nộp từ 28/12.** |

## 8. Quy ước làm việc

- **Kho Git:** kho từ xa đã có (`origin`, nhánh `main`, một commit "first commit"). Mọi người clone về, làm trên nhánh riêng và gửi pull request. Chưa commit khung mã nào lên kho; việc đó cần nhóm trưởng xác nhận.
- **Nhánh:** mỗi thành viên một nhánh `<Ten>`; mỗi nhiệm vụ một pull request. Nhánh báo cáo đặt tên `report-<mục>`.
- **Nhập mã:** người kiểm chéo đọc mã, chạy `cargo test`, rồi mới nhập vào `main`. Không đẩy thẳng lên `main`.
- **Hoàn thành nhiệm vụ:** chỉ tính là xong khi đạt hết yêu cầu ở mục 3, test của nhiệm vụ không còn `CHUA CAI`, và đã qua kiểm tra chéo.
- **Giao diện giữa các nhiệm vụ:** các hàm `pub` trong `src/` là hợp đồng giữa các thành viên. Không đổi chữ ký khi chưa báo cả nhóm.
- **Bí mật:** không đưa khóa, pepper, mật khẩu thật vào Git. Đọc từ biến môi trường `NOTES_PEPPER`, `NOTES_JWT_SECRET`.
- **Không tự viết thuật toán mã hóa.** Chỉ ghép các thư viện chuẩn; việc đáng làm là dùng đúng (xem mục 10).
- **Báo tiến độ:** cập nhật bảng ở mục 9 sau mỗi mốc; báo sớm nếu trễ quá 1 ngày.
- **Số liệu báo cáo:** chỉ ghi số lấy từ lần chạy thật, ghi rõ commit, máy và ngày chạy.
- **Chuẩn bị vấn đáp:** giảng viên sẽ hỏi trực tiếp lúc demo (buổi 10/12). Mỗi người phải hiểu cả những phần mình không viết.

Kênh liên lạc: (?)

## 9. Theo dõi tiến độ

Cập nhật ngày 23/12/2026. Phiên bản dùng: Rust 1.96.0.

| Mã | Trạng thái | Ngày xong | Ghi chú |
|---|---|---|---|
| NV1 | Xong | 20/12 | PR #18 đã vào `main`, Cường kiểm chéo |
| NV2 | Xong | 20/12 | 18 hàm đã cài; `NOTES_STRICT=1 cargo test --test auth_test` đạt 27/27. Ngày 20/12 sửa theo review PR #22: bỏ `tiny_http`, server tự đọc socket (giới hạn header, thân, thời gian đọc, gửi và đọc bỏ sau khi trả lời; mỗi kết nối một luồng; mỗi IP tối đa 16 kết nối), chuẩn hóa đường dẫn, che token trong log, link đã dọn vẫn trả 410 trong 24 giờ, lưu tệp lỗi thì hoàn tác, mỗi IP mỗi phút tối đa 10 lần đăng ký/đăng nhập sai và 60 lần tính cả đăng nhập đúng; thêm chỗ lưu khóa bí mật X25519 đã bọc cho NV4; Argon2 ở bản debug được bật tối ưu. Đường dẫn NV4 (`/keys`, `/envelopes`) trong `server/http.rs` trả 501 cho tới khi nhánh `Nhi-nv4-p2` vào `main` |
| NV3 | Xong | 21/12 | PR #23 (hàm thuần) và PR #27 (route HTTP, `require_auth`) đã vào `main`, Nhi kiểm chéo |
| NV4 | Đang làm | | PR #19 (hàm thuần) và PR #26 (khóa phiên có xác thực người gửi) đã vào `main`; `/keys`, `/envelopes` nằm ở nhánh `Nhi-nv4-p2`, chưa mở PR |
| NV5 | Đang làm | | PR #25: đăng ký, đăng nhập, tải lên, liệt kê, tải về, xóa, chia sẻ, mở link, hủy chia sẻ; `client_test` chạy client thật với server thật. `send`, `inbox` đã viết ở nhánh `Phat-nv5-e2e`, chờ `Nhi-nv4-p2` vào `main` |
| NV6 | Chưa bắt đầu | | |
| NV7 | Mục 2 có bản nháp (nhánh `report-2`); các mục khác chưa viết | | **Chưa dịch ra PDF được lần nào**: MiKTeX trên máy dựng khung thiếu `extsizes`, `geometry`, `babel-vietnamese` và không tải được gói (không kết nối `api2.miktex.org`). Mới kiểm tra tĩnh: ngoặc cân bằng, `\input`, `\cite`, `\ref` đều khớp. Người đầu tiên dịch (người có máy đã chạy được Lab 01) cần dịch thử và sửa lỗi nếu có, hoặc dùng Overleaf |

## 10. Rủi ro và phương án xử lý

| Rủi ro | Phương án xử lý | Người theo dõi |
|---|---|---|
| Nhóm chưa quen Rust | Làm trước các hàm thuần (NV1, NV3, NV4) để quen; nếu sau 2 ngày (hạn NV1 là 18/12) vẫn kẹt thì họp lại; đổi ngôn ngữ nghĩa là viết lại khung `project_02_source/` | |
| **Gửi khóa ghi chú lên server qua URL** | Đề gợi ý "tạo URL từ ID, khóa mã hóa và hạn": nếu đặt khóa trong đường dẫn thì server đọc được ghi chú. Đặt khóa sau `#`; test `url_round_trip_and_key_stays_in_fragment` kiểm tra điều này | NV3 |
| **Gửi mật khẩu gốc lên server** | Nếu khóa mã hóa dẫn xuất từ mật khẩu mà client gửi mật khẩu gốc, server tự tính ra khóa. Chỉ gửi `login_secret`, tách độc lập với `master_key`; test `kdf_is_deterministic_and_separates_login_from_master` | NV1 |
| Dùng lại nonce AES-GCM | Nonce ngẫu nhiên mới mỗi lần; test `nonce_is_fresh_each_time` | NV1 |
| Diffie-Hellman bị man-in-the-middle | Đề chỉ yêu cầu trao đổi khóa, nhưng phải ghi trong báo cáo; có dấu vân tay khóa để đối chiếu | NV4 |
| Dùng sai thư viện nên mất an toàn | Mỗi thư viện có một dòng trong bảng mục 5; người kiểm chéo đọc tài liệu thư viện, không chỉ đọc mã | Người kiểm chéo |
| Báo cáo làm dồn vào cuối | Mỗi người nháp mục của mình trước 25/12 | |
| Dịch được trên máy nhóm nhưng lỗi trên máy chấm | Giải nén zip và dịch thử trên một máy khác; chốt phiên bản Rust trong báo cáo; giữ `Cargo.lock` trong zip | NV6 |
| Máy chấm không có mạng để tải crate | Hỏi thầy, hoặc đóng gói thư mục `vendor/` (`cargo vendor`) vào zip | NV6 |

## 11. Danh sách kiểm tra trước khi nộp

- [ ] Tên tệp là `<MSSV1-MSSV2-MSSV3-MSSV4>.zip`, MSSV xếp theo danh sách lớp
- [ ] Có đủ `project_02_source`, `project_02_report`, `project_02_test`
- [ ] Không kèm `target/`, `.git`, tệp khóa/phiên, dữ liệu thử
- [ ] Giải nén zip, `cargo build` thành công, **không cảnh báo**
- [ ] `NOTES_STRICT=1 cargo test` báo hết `ok`, không còn `CHUA CAI`
- [ ] Kịch bản chạy thử từ đầu đến cuối chạy được (README mục "Chạy thử")
- [ ] Pepper và khóa JWT không nằm trong mã nguồn
- [ ] Server chỉ lưu dữ liệu đã mã hóa: mở tệp dữ liệu của server kiểm tra không thấy nội dung ghi chú
- [ ] Báo cáo là PDF, đủ 6 mục, **không có mã nguồn**, có sơ đồ kiến trúc và sơ đồ luồng
- [ ] Báo cáo ghi tên và phiên bản mọi thư viện và công cụ, khớp `Cargo.lock`
- [ ] Báo cáo có bảng mức độ đóng góp, tổng 100%
- [ ] Số liệu trong báo cáo khớp bản mã nộp (ghi commit)
- [ ] Mỗi người hiểu cả hệ thống để trả lời vấn đáp

## 12. Quyết định cần cả nhóm chốt trong buổi họp đầu

| # | Vấn đề | Đề xuất của bản nháp | Lý do |
|---|---|---|---|
| 1 | Ngôn ngữ | **Rust: ĐÃ CHỐT 16/12/2026** | Có sẵn trên máy; thư viện mật mã RustCrypto phổ biến; một lệnh `cargo` dịch và chạy test. Giảng viên cho phép Go/Rust và khuyến khích "học cái mới". Nếu cả nhóm quen C++ hơn thì đổi, nhưng khi đó phải tự lo thư viện HTTP và JSON |
| 2 | Giao diện | **Dòng lệnh (CLI): ĐÃ CHỐT 16/12/2026.** Nếu còn thời gian sau khi xong mọi nhiệm vụ thì Lê Tấn Phát nâng cấp thành giao diện | Đề không yêu cầu GUI; giảng viên nói giao diện "quan trọng nhưng có thì tốt". CLI nhanh nhất, kiểm tra được và dễ viết test. Nâng cấp giao diện là việc thêm, **không được làm trễ hạn 28/12 hay 30/12**; mã mã hóa vẫn nằm ở Rust, không chuyển sang JavaScript (đề chỉ cho C++/Rust/Go) |
| 3 | Client chạy theo kiểu nào | Mỗi lệnh nhập lại mật khẩu, hoặc chế độ tương tác | `master_key` không ghi ra đĩa |
| 4 | Lưu trữ phía server | Bảng trong bộ nhớ + tệp JSON | Không cần cơ sở dữ liệu, ít phụ thuộc |
| 5 | Người kiểm chéo | Bảng mục 3 | Đổi theo ai rảnh khi phần đó xong |
| 6 | Link yêu cầu đăng nhập? | Chỉ làm tùy chọn nếu còn thời gian | Đề ghi "nếu có" |
| 7 | Làm thêm điểm cộng? | Tùy: HTTPS, giao diện web, ký khóa công khai | Đề có chỗ cho "tính năng nâng cao (nếu có)" |
| 8 | Giảng viên hướng dẫn, kênh liên lạc | Điền từ trang môn học | Hạn nộp đã chốt 30/12/2026 |

### Lý do chọn Rust (chốt 16/12/2026)

Đề cho phép C++, Rust hoặc Go. Nhóm chọn Rust vì:

1. **An toàn bộ nhớ ngay khi dịch.** Đồ án xử lý khóa và dữ liệu mật. Lỗi tràn bộ đệm hay dùng vùng nhớ đã giải phóng là nguồn lỗ hổng phổ biến trong C++, còn Rust chặn các lỗi này ở bước dịch.
2. **Xóa khóa khỏi bộ nhớ được kiểm soát.** Đề yêu cầu khóa phiên bị hủy sau khi dùng. Gói `zeroize` ghi đè khóa khi bỏ đi; Go có bộ gom rác nên khó đảm bảo không còn bản sao.
3. **Thư viện mật mã chuẩn, tách từng gói.** RustCrypto có `aes-gcm`, `argon2`, `hkdf`, `x25519-dalek`; không phải tự cài OpenSSL như C++. Mọi gói và phiên bản ghi trong `Cargo.lock`, tiện điền bảng thư viện của báo cáo.
4. **Dịch lại được trên máy khác.** `cargo build` và `cargo test` một lệnh, `Cargo.lock` cố định phiên bản. Giảng viên dịch từ tệp zip ít rủi ro lỗi cấu hình.
5. **Khung và test đã dựng và chạy được** (`cargo build` không cảnh báo, 32 test), và máy dựng khung có sẵn Rust 1.96.0 (Go chưa cài).
6. Giảng viên cho phép Go/Rust và khuyến khích "học thử cái mới" (buổi vấn đáp 10/12).

**Cái giá phải chấp nhận:** Rust khó học hơn Go (borrow checker, lifetime) và dịch lần đầu chậm; thời gian chỉ còn đến 28/12. Giảm rủi ro bằng cách làm trước các hàm thuần (NV1, NV3, NV4) để quen cú pháp. Hạn chế đã biết khi nói trong báo cáo: `zeroize` chỉ xóa bản mà mã của nhóm giữ, không kiểm soát được hết các bản sao do thư viện hoặc hệ điều hành tạo ra.

## 13. Mức độ đóng góp

Điền khi viết báo cáo (đề yêu cầu có bảng này ở bìa). Mặc định 25% mỗi người; chỉnh theo thực tế.

| MSSV | Họ và tên | Đóng góp | Ghi chú |
|---|---|---|---|
| 24120029 | Võ Văn Cường | 25% | |
| 24120100 | Tô Tuệ Nghi | 25% | |
| 24120113 | Trần Hoàng Nhi | 25% | |
| 24120115 | Lê Tấn Phát | 25% | |
