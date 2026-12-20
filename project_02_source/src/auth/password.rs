//! NV2: luu mat khau tren server bang Argon2id + salt rieng + pepper.
//!
//! Server chi nhan `login_secret` (da dan xuat o client, xem `crypto::kdf`),
//! khong bao gio nhan mat khau goc. Van hash them mot lan: lo co so du lieu
//! thi `login_secret` cung khong bi lo.
//!
//! Cach ket hop pepper: dung tham so "secret" co san cua Argon2 (RFC 9106, muc 3.1),
//! khong tu ghep chuoi. Pepper khong nam trong chuoi PHC, nen ke lay duoc tep du lieu
//! cua server ma khong co pepper thi khong do mat khau offline duoc.

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};

use crate::{Error, Result};

/// Tien to chuoi PHC duy nhat ma server chap nhan.
const PHC_PREFIX: &str = "$argon2id$";

/// Tham so Argon2id phia server: m = 19 MiB, t = 2, p = 1 (muc toi thieu OWASP khuyen nghi,
/// cung la mac dinh cua crate `argon2`). `login_secret` da la gia tri ngau nhien cao
/// (client da chay Argon2id rieng), nen lop hash nay chu yeu de chong lo co so du lieu.
fn hasher(pepper: &[u8]) -> Result<Argon2<'_>> {
    Argon2::new_with_secret(pepper, Algorithm::Argon2id, Version::V0x13, Params::DEFAULT)
        .map_err(|e| Error::Crypto(format!("khoi tao Argon2id: {e}")))
}

/// Tra ve chuoi PHC (`$argon2id$...`) chua san tham so va salt.
/// `pepper` la bi mat cua server, KHONG luu cung co so du lieu (doc tu bien moi truong).
pub fn hash_password(login_secret: &[u8], pepper: &[u8]) -> Result<String> {
    // Salt 16 byte ngau nhien moi lan, lay tu bo sinh ngau nhien cua he dieu hanh.
    let phc: PasswordHash =
        PasswordHasher::<PasswordHash>::hash_password(&hasher(pepper)?, login_secret)
            .map_err(|e| Error::Crypto(format!("hash mat khau: {e}")))?;
    Ok(phc.to_string())
}

/// `Ok(true)` neu khop, `Ok(false)` neu sai, `Err` neu chuoi PHC hong.
/// So sanh khong duoc ro ri thoi gian (dung ham cua thu vien, khong tu so sanh chuoi).
pub fn verify_password(login_secret: &[u8], pepper: &[u8], phc: &str) -> Result<bool> {
    // Chi chap nhan hash do chinh server tao ra (Argon2id); khong de chuoi PHC
    // trong co so du lieu tu chon thuat toan yeu hon.
    if !phc.starts_with(PHC_PREFIX) {
        return Err(Error::Invalid("chuoi PHC khong phai Argon2id".into()));
    }
    let parsed =
        PasswordHash::new(phc).map_err(|e| Error::Invalid(format!("chuoi PHC hong: {e}")))?;
    // Thu vien so sanh dau ra bang ham hang-thoi-gian (xem `password_hash::Output`).
    match hasher(pepper)?.verify_password(login_secret, &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::PasswordInvalid) => Ok(false),
        Err(e) => Err(Error::Invalid(format!("chuoi PHC hong: {e}"))),
    }
}
