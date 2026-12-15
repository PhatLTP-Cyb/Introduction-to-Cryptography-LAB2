# Tổng quan đồ án Lab 02: Ứng dụng chia sẻ ghi chú bảo mật

Môn Nhập môn Mã hóa – Mật mã, FIT-HCMUS · **Hạn nộp: chưa biết (3 tuần từ ngày đăng đề)**

Tài liệu gốc: [Lab02.pdf](Lab02.pdf) · Phân công: [PhanCongCongViec.md](PhanCongCongViec.md) · Khung mã: [project_02_source](project_02_source/README.md) · Buổi vấn đáp: [guides/GHI_CHU_VAN_DAP_10-12.md](guides/GHI_CHU_VAN_DAP_10-12.md)

## 1. Đồ án làm gì

Một hệ thống client–server nhỏ (chạy trên cùng một máy là đủ) để người dùng lưu và chia sẻ ghi chú, với ba yêu cầu bảo mật:

1. **Server không đọc được ghi chú.** Mã hóa xảy ra ở client trước khi dữ liệu rời máy.
2. **Chỉ người hợp lệ mới vào được.** Mật khẩu được hash an toàn, phiên làm việc bằng token.
3. **Chia sẻ có kiểm soát.** Link tạm thời có hạn dùng; chia sẻ đầu-cuối giữa hai người dùng bằng khóa phiên Diffie-Hellman.

"Ghi chú" là tệp bất kỳ (.txt, .pdf, .docx…). Không cần viết trình soạn thảo.

Bốn khối theo đề:

| Khối | Đề yêu cầu | Phần trong khung mã |
|---|---|---|
| Client-side encryption | AES, chọn mode đúng để vừa bí mật vừa toàn vẹn; mỗi ghi chú một khóa riêng | `crypto/` (NV1) |
| User authentication | Hash + salt (+ pepper) cho mật khẩu; JWT cho phiên | `auth/`, `server/` (NV2) |
| Time-sensitive access control | Link tạm thời, hạn dùng, số lượt, thu hồi; server thực thi | `share/` (NV3) |
| End-to-end encryption | Diffie-Hellman tạo khóa phiên, hủy sau khi dùng | `e2e/` (NV4) |

Cộng thêm client dòng lệnh để dùng được hệ thống (`client/`, NV5).

## 2. Kiến trúc

```text
      MAY NGUOI DUNG (tin cay)                         SERVER (khong tin cay, khong doc duoc ghi chu)
  +----------------------------------+            +-------------------------------------------+
  |  client                          |            |  http (tiny_http)                         |
  |   - nhap mat khau                |   HTTP     |    |                                      |
  |   - kdf: mat khau -> login_secret| ---------> |  Service: dang ky, dang nhap, JWT         |
  |                    -> master_key |            |    |                                      |
  |   - aead: ma hoa tep (AES-GCM)   |            |  Store: chi giu                           |
  |   - keywrap: boc khoa ghi chu    | <--------- |    - hash mat khau (Argon2id+pepper)      |
  |   - e2e: X25519 + HKDF           |  du lieu   |    - blob da ma hoa + khoa da boc         |
  |   - share: ghep link, giu khoa   |  da ma hoa |    - ban ghi chia se (han, luot, thu hoi) |
  +----------------------------------+            +-------------------------------------------+
        master_key, khoa ghi chu                       KHONG BAO GIO co: mat khau goc, master_key,
        chi nam trong bo nho client                    khoa ghi chu, ban ro
```

Ranh giới tin cậy là điểm quan trọng nhất của thiết kế: mọi thứ bên trái là bí mật, mọi thứ bên phải được coi như có thể bị kẻ xấu đọc.

## 3. Các luồng chính

### 3.1. Đăng ký và đăng nhập

1. Client sinh `salt` ngẫu nhiên, chạy Argon2id rồi HKDF trên mật khẩu, ra hai giá trị **độc lập**: `login_secret` và `master_key`.
2. Client gửi `(tên, salt, login_secret)`. **Mật khẩu gốc và `master_key` không bao giờ rời máy.**
3. Server băm `login_secret` thêm một lần nữa bằng Argon2id với salt riêng và pepper, rồi lưu.
4. Đăng nhập: client xin `salt` (server trả salt giả nhất quán với tên không tồn tại, để không lộ ai đã đăng ký), tính lại `login_secret`, gửi lên. Đúng thì server cấp JWT ngắn hạn.

Vì sao tách hai giá trị: nếu client gửi mật khẩu gốc, hoặc dùng chính `login_secret` làm khóa mã hóa, thì server tự tính được khóa và đọc được mọi ghi chú.

### 3.2. Tải lên và tải về ghi chú cá nhân

1. Client sinh khóa ghi chú ngẫu nhiên 256 bit (mỗi ghi chú một khóa).
2. Mã hóa tệp bằng AES-256-GCM, nonce ngẫu nhiên, `note_id` làm dữ liệu xác thực kèm theo (AAD).
3. Bọc khóa ghi chú bằng `master_key`, rồi gửi `(blob, khóa đã bọc)` lên server.
4. Tải về: lấy cả hai, gỡ bọc bằng `master_key`, giải mã. GCM tự phát hiện nếu blob bị sửa.

### 3.3. Link tạm thời

1. Chủ ghi chú gỡ bọc khóa ghi chú, rồi xin server tạo bản ghi chia sẻ `(token, note_id, hạn, số lượt tối đa)`.
2. Link: `http://host:port/s/<token>#<khóa ghi chú base64url>`.
3. **Khóa nằm sau dấu `#`**: phần này không gửi lên server. Server thực thi hạn dùng nhưng không có khóa để đọc ghi chú.
4. Người nhận mở link: client gửi `GET /s/<token>`, server kiểm tra thu hồi → hết hạn → hết lượt rồi trả blob; client giải mã bằng khóa từ fragment.
5. Chủ ghi chú hủy chia sẻ: server xóa bản ghi. Tác vụ định kỳ xóa bản ghi hết hạn.

Đề gợi ý "tạo URL từ ID ghi chú, khóa mã hóa và thời gian hết hạn". Nếu ghép cả khóa vào đường dẫn thì server nhìn thấy khóa. Đây là điểm cần giải thích trong báo cáo.

### 3.4. Chia sẻ đầu-cuối giữa hai người dùng

Mỗi người dùng có một cặp khóa X25519 lâu dài; khóa công khai lưu trên server. Alice gửi ghi chú cho Bob:

1. Alice sinh cặp khóa **tạm thời**, tính DH(bí mật tạm, công khai của Bob).
2. HKDF với `context = note_id | alice | bob` ra **khóa phiên** (mỗi lần chia sẻ một khóa khác nhau).
3. Alice bọc khóa ghi chú bằng khóa phiên, gửi `(công khai tạm, khóa đã bọc)` lên server, rồi **xóa** khóa tạm và khóa phiên khỏi bộ nhớ.
4. Bob tính DH(bí mật của Bob, công khai tạm của Alice), ra cùng khóa phiên, gỡ bọc, đọc ghi chú.

Lỗ hổng cần nói thẳng trong báo cáo: DH thuần không xác thực. Server không tin cậy có thể thay khóa công khai của Bob bằng của nó (man-in-the-middle). Giảm nhẹ: **dấu vân tay khóa** để hai người đối chiếu qua kênh khác. Cải tiến sau: ký khóa công khai.

## 4. Quyết định thiết kế đã đề xuất

| Vấn đề | Chọn | Lý do |
|---|---|---|
| Ngôn ngữ | Rust | Đề cho phép; có sẵn trên máy; hệ sinh thái RustCrypto phổ biến |
| Mode AES | AES-256-GCM | AEAD: một thao tác cho cả bí mật và toàn vẹn; ECB lộ mẫu, CBC/CTR không tự phát hiện sửa đổi |
| Băm mật khẩu | Argon2id | Khuyến nghị hiện hành, chống phần cứng song song |
| Phiên | JWT HS256 ngắn hạn | Đủ cho bài, đơn giản; nhóm giải thích vì sao cố định thuật toán |
| Trao đổi khóa | X25519 + HKDF | Nhanh, ít cấu hình sai hơn DH modulo p của Lab 01 |
| Lưu trữ server | Bộ nhớ + tệp JSON | Không cần cơ sở dữ liệu |
| Giao diện | Dòng lệnh | Đề không yêu cầu GUI |

Dùng X25519 thay vì Diffie-Hellman số nguyên tố an toàn của Lab 01 là lựa chọn thực tế. Nếu giảng viên muốn thấy lại DH modulo p thì đổi được, ghi vào mục 12 của `PhanCongCongViec.md`.

## 5. Những lỗi phổ biến cần tránh

| Lỗi | Hậu quả | Chỗ kiểm tra bằng test |
|---|---|---|
| Gửi mật khẩu gốc hoặc dùng cùng một giá trị cho đăng nhập và mã hóa | Server đọc được mọi ghi chú | `kdf_is_deterministic_and_separates_login_from_master` |
| Đặt khóa ghi chú trong phần đường dẫn của URL | Server thấy khóa | `url_round_trip_and_key_stays_in_fragment` |
| Dùng lại nonce AES-GCM với cùng khóa | Mất cả bí mật lẫn xác thực | `nonce_is_fresh_each_time` |
| Không gắn `note_id` vào AAD | Kẻ xấu hoán đổi blob giữa các ghi chú | `wrong_key_or_wrong_aad_fails` |
| JWT chấp nhận `alg: none` hoặc không kiểm tra hạn | Giả mạo phiên | `jwt_rejects_expired_tampered_and_wrong_secret` |
| Báo lỗi khác nhau cho "sai tên" và "sai mật khẩu" | Dò ra tên đã đăng ký | `login_errors_do_not_reveal_which_part_was_wrong` |
| Chấp nhận khóa công khai bậc thấp | Khóa phiên đoán được | `low_order_public_key_is_rejected` |
| Quên xóa khóa tạm sau khi dùng | Vi phạm yêu cầu "khóa phiên hủy sau khi dùng" | `end_to_end_note_key_transfer` |

## 6. Giới hạn

- Đây là bài tập học tập, không dùng cho hệ thống thật. Khung chưa có HTTPS: trên mạng thật, kẻ nghe lén thấy token và metadata.
- Server chỉ nghe `127.0.0.1` theo mặc định.
- Server vẫn biết metadata: ai tải lên, kích thước, thời điểm, ai chia sẻ cho ai.
- Mất mật khẩu là mất ghi chú: `master_key` không thể khôi phục.
