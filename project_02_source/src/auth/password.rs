//! NV2: luu mat khau tren server bang Argon2id + salt rieng + pepper.
//!
//! Server chi nhan `login_secret` (da dan xuat o client, xem `crypto::kdf`),
//! khong bao gio nhan mat khau goc. Van hash them mot lan: lo co so du lieu
//! thi `login_secret` cung khong bi lo.
#![allow(unused_variables)] // TODO(NV2): bo dong nay khi cai xong

use crate::{not_implemented, Result};

/// Tra ve chuoi PHC (`$argon2id$...`) chua san tham so va salt.
/// `pepper` la bi mat cua server, KHONG luu cung co so du lieu (doc tu bien moi truong).
pub fn hash_password(login_secret: &[u8], pepper: &[u8]) -> Result<String> {
    // TODO(NV2): salt ngau nhien moi lan; ket hop pepper (vi du Argon2 secret hoac HMAC truoc).
    not_implemented!("password::hash_password");
}

/// `Ok(true)` neu khop, `Ok(false)` neu sai, `Err` neu chuoi PHC hong.
/// So sanh khong duoc ro ri thoi gian (dung ham cua thu vien, khong tu so sanh chuoi).
pub fn verify_password(login_secret: &[u8], pepper: &[u8], phc: &str) -> Result<bool> {
    not_implemented!("password::verify_password");
}
