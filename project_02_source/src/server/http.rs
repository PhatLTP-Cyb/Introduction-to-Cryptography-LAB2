//! NV2: lop HTTP mong tren `Service` (goi y thu vien `tiny_http`).
//!
//! Cac duong dan de xuat (nhom co the doi, nho ghi vao bao cao):
//!
//! | Phuong thuc | Duong dan              | Can token | Muc dich |
//! |-------------|------------------------|-----------|----------|
//! | POST        | /register              | Khong     | Dang ky |
//! | GET         | /salt?user=            | Khong     | Lay salt KDF |
//! | POST        | /login                 | Khong     | Dang nhap, nhan JWT |
//! | POST/GET    | /notes                 | Co        | Tai len / liet ke |
//! | GET/DELETE  | /notes/{id}            | Co        | Tai ve / xoa |
//! | POST        | /notes/{id}/share      | Co        | Tao link (NV3) |
//! | DELETE      | /shares/{token}        | Co        | Huy chia se (NV3) |
//! | GET         | /s/{token}             | Khong     | Mo link tam thoi (NV3) |
//! | PUT/GET     | /keys, /keys/{user}    | Co        | Khoa cong khai E2E (NV4) |
//! | POST/GET    | /envelopes             | Co        | Gui / nhan khoa da boc E2E (NV4) |
#![allow(unused_variables)] // TODO(NV2): bo dong nay khi cai xong

use crate::server::Service;
use crate::{not_implemented, Result};

/// Chay server tai `addr` (vi du "127.0.0.1:8080"). Chan cho den khi tat.
pub fn serve(service: Service, addr: &str) -> Result<()> {
    // TODO(NV2): chi nghe 127.0.0.1 mac dinh. Neu muon HTTPS thi ghi vao "Cai tien tuong lai".
    not_implemented!("http::serve");
}
