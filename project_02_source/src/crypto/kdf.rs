//! NV1: dan xuat khoa tu mat khau, chay o client.
//!
//! Mot mat khau, hai gia tri doc lap:
//! - `login_secret`: gui len server de dang nhap (server khong dung no lam khoa);
//! - `master_key`: o lai may client, dung de boc khoa cac ghi chu.
//!
//! Neu gui chinh mat khau goc len server thi server tu tinh duoc master_key
//! va doc duoc moi ghi chu, mat tinh chat client-side encryption.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Key, Result};

const SALT_LEN: usize = 16;
const ARGON2_M_COST_KIB: u32 = 65_536;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 4;
const ARGON2_OUT_LEN: usize = 32;

const HKDF_INFO_LOGIN: &[u8] = b"securenotes-v1-login-secret";
const HKDF_INFO_MASTER: &[u8] = b"securenotes-v1-master-key";

/// Argon2id roi tach bang HKDF (nhan khac nhau cho moi gia tri).
/// `salt` la salt rieng cua tung nguoi dung, server luu va tra lai khi dang nhap.
/// Cung (password, salt) phai luon ra cung ket qua.
pub fn derive_login_and_master(password: &str, salt: &[u8]) -> Result<(Key, Key)> {
    let params = Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(ARGON2_OUT_LEN),
    )
    .map_err(|e| Error::Crypto(format!("tham so Argon2id khong hop le: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut intermediate = Zeroizing::new([0u8; ARGON2_OUT_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *intermediate)
        .map_err(|e| Error::Crypto(format!("dan xuat Argon2id that bai: {e}")))?;

    let hkdf = Hkdf::<Sha256>::new(None, &*intermediate);
    let mut login_secret = Zeroizing::new([0u8; 32]);
    let mut master_key = Zeroizing::new([0u8; 32]);

    hkdf.expand(HKDF_INFO_LOGIN, &mut *login_secret)
        .map_err(|e| Error::Crypto(format!("HKDF expand login_secret that bai: {e}")))?;
    hkdf.expand(HKDF_INFO_MASTER, &mut *master_key)
        .map_err(|e| Error::Crypto(format!("HKDF expand master_key that bai: {e}")))?;

    Ok((*login_secret, *master_key))
}

/// Sinh salt ngau nhien 16 byte cho nguoi dung moi.
pub fn generate_salt() -> Result<[u8; 16]> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt)
        .map_err(|e| Error::Crypto(format!("khong sinh duoc salt ngau nhien: {e}")))?;
    Ok(salt)
}
