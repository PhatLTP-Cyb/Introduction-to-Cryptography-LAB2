//! NV1: dan xuat khoa tu mat khau, chay o client.
//!
//! Mot mat khau, hai gia tri doc lap:
//! - `login_secret`: gui len server de dang nhap (server khong dung no lam khoa);
//! - `master_key`: o lai may client, dung de boc khoa cac ghi chu.
//!
//! Neu gui chinh mat khau goc len server thi server tu tinh duoc master_key
//! va doc duoc moi ghi chu, mat tinh chat client-side encryption.
#![allow(unused_variables)] // TODO(NV1): bo dong nay khi cai xong

use crate::{not_implemented, Key, Result};

/// Argon2id roi tach bang HKDF (nhan khac nhau cho moi gia tri).
/// `salt` la salt rieng cua tung nguoi dung, server luu va tra lai khi dang nhap.
/// Cung (password, salt) phai luon ra cung ket qua.
pub fn derive_login_and_master(password: &str, salt: &[u8]) -> Result<(Key, Key)> {
    // TODO(NV1): chon tham so Argon2id (bo nho, so vong) va ghi ly do vao bao cao muc 3.
    not_implemented!("kdf::derive_login_and_master");
}

/// Sinh salt ngau nhien 16 byte cho nguoi dung moi.
pub fn generate_salt() -> Result<[u8; 16]> {
    not_implemented!("kdf::generate_salt");
}
