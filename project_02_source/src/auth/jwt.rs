//! NV2: token phien lam viec (JWT).
//!
//! Token song ngan (goi y 15 phut). `now` truyen tu ngoai vao de test het han
//! ma khong phai cho that.
#![allow(unused_variables)] // TODO(NV2): bo dong nay khi cai xong

use crate::{not_implemented, Result, UnixSecs};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    /// Ten nguoi dung.
    pub sub: String,
    /// Thoi diem het han (giay Unix).
    pub exp: UnixSecs,
}

/// Cap token cho `username`, het han sau `ttl_secs` giay ke tu `now`.
pub fn issue_token(secret: &[u8], username: &str, ttl_secs: u64, now: UnixSecs) -> Result<String> {
    // TODO(NV2): chon thuat toan co dinh (vi du HS256), khong cho token tu chon `alg`.
    not_implemented!("jwt::issue_token");
}

/// Kiem tra chu ky va han dung. Token bi sua, sai khoa hoac het han
/// deu tra ve `Error::Auth`.
pub fn verify_token(secret: &[u8], token: &str, now: UnixSecs) -> Result<Claims> {
    // TODO(NV2): chu y thu vien co the kiem tra `exp` theo dong ho he thong;
    // phai kiem tra theo `now` truyen vao.
    not_implemented!("jwt::verify_token");
}
