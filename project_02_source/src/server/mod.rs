//! NV2: logic cua server (khong phu thuoc HTTP, de test duoc truc tiep).
//!
//! `Service` la phan "nao" cua server; `http.rs` chi dich yeu cau HTTP thanh
//! cac loi goi vao `Service`. Server chi giu du lieu da ma hoa va metadata.

pub mod http;
pub mod store;

use hkdf::Hkdf;
use sha2::Sha256;

use crate::auth::{jwt, password};
use crate::{Error, Result, UnixSecs};

/// Tuoi tho token phien: 15 phut.
pub const TOKEN_TTL_SECS: u64 = 15 * 60;
/// Do dai salt gia tra ve cho ten chua dang ky; bang do dai salt that cua `crypto::kdf`.
pub const FAKE_SALT_LEN: usize = 16;
/// Gioi han do dai ten dang nhap.
pub const MAX_USERNAME_LEN: usize = 32;
/// Salt KDF client gui len phai dai dung 16 byte (`crypto::kdf::generate_salt`), bang salt gia:
/// neu cho do dai khac thi chi can nhin do dai salt la biet ten nao da dang ky.
const KDF_SALT_LEN: usize = FAKE_SALT_LEN;
/// Gioi han `login_secret` (client gui 32 byte; chan gia tri qua lon de khong ton CPU).
const MAX_LOGIN_SECRET_LEN: usize = 1024;

/// Nhan HKDF cho salt gia, tach biet voi moi cach dung pepper khac.
const FAKE_SALT_INFO: &[u8] = b"securenotes-v1 fake-kdf-salt";

pub struct Service {
    pub store: store::Store,
    pepper: Vec<u8>,
    jwt_secret: Vec<u8>,
    /// Hash gia dung khi dang nhap bang ten khong ton tai: van chay Argon2id mot lan
    /// de thoi gian tra loi khong lo ten nao da dang ky.
    dummy_hash: String,
}

/// Mot loi chung cho moi truong hop dang nhap that bai.
fn login_failed() -> Error {
    Error::Auth("sai ten dang nhap hoac mat khau".into())
}

/// Ten hop le: 1..=32 ky tu, chi chu cai ASCII, chu so, `_`, `-`, `.`.
/// Gioi han bang chu de ten di duoc trong URL (`/keys/{user}`, `?user=`) ma khong can ma hoa.
pub fn valid_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_USERNAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

impl Service {
    /// `pepper` va `jwt_secret` doc tu bien moi truong luc khoi dong server.
    pub fn new(pepper: Vec<u8>, jwt_secret: Vec<u8>) -> Self {
        // Hash ngau nhien, khong ai biet mat khau goc; neu loi thi dang nhap gia van tra cung loi.
        let mut filler = [0u8; 32];
        let _ = getrandom::fill(&mut filler);
        let dummy_hash = password::hash_password(&filler, &pepper).unwrap_or_default();
        Service {
            store: store::Store::default(),
            pepper,
            jwt_secret,
            dummy_hash,
        }
    }

    /// Dang ky. Ten da ton tai -> `Error::Conflict`. Ten/secret rong -> `Error::Invalid`.
    pub fn register(&mut self, username: &str, kdf_salt: &[u8], login_secret: &[u8]) -> Result<()> {
        if !valid_username(username) {
            return Err(Error::Invalid(format!(
                "ten dang nhap phai dai 1-{MAX_USERNAME_LEN} ky tu, chi gom chu, so, '_', '-', '.'"
            )));
        }
        if login_secret.is_empty() || login_secret.len() > MAX_LOGIN_SECRET_LEN {
            return Err(Error::Invalid("login_secret rong hoac qua dai".into()));
        }
        if kdf_salt.len() != KDF_SALT_LEN {
            return Err(Error::Invalid(format!(
                "salt KDF phai dai dung {KDF_SALT_LEN} byte"
            )));
        }
        // Kiem tra trung ten truoc khi hash de khong ton Argon2 vo ich.
        if self.store.get_user(username).is_ok() {
            return Err(Error::Conflict);
        }
        let password_hash = password::hash_password(login_secret, &self.pepper)?;
        self.store.put_user(store::UserRecord {
            username: username.to_string(),
            kdf_salt: kdf_salt.to_vec(),
            password_hash,
        })
    }

    /// Salt de client dan xuat khoa. Voi ten khong ton tai van tra ve salt gia
    /// (co dinh theo ten) de khong lo ten nao da dang ky.
    pub fn kdf_salt(&self, username: &str) -> Result<Vec<u8>> {
        if let Ok(user) = self.store.get_user(username) {
            return Ok(user.kdf_salt.clone());
        }
        // Salt gia = HKDF(pepper, ten): co dinh theo ten, nhung ke khong co pepper
        // khong tinh truoc duoc nen khong phan biet duoc voi salt that.
        let hk = Hkdf::<Sha256>::new(Some(FAKE_SALT_INFO), &self.pepper);
        let mut salt = vec![0u8; FAKE_SALT_LEN];
        hk.expand(username.as_bytes(), &mut salt)
            .map_err(|_| Error::Crypto("HKDF salt gia".into()))?;
        Ok(salt)
    }

    /// Dang nhap. Sai ten hoac sai mat khau deu bao cung mot loi `Error::Auth`.
    /// Thanh cong tra ve JWT.
    pub fn login(&mut self, username: &str, login_secret: &[u8], now: UnixSecs) -> Result<String> {
        let ok = match self.store.get_user(username) {
            Ok(user) => matches!(
                password::verify_password(login_secret, &self.pepper, &user.password_hash),
                Ok(true)
            ),
            Err(_) => {
                // Ten khong ton tai: van chay Argon2id tren hash gia de tra loi mat cung thoi gian.
                let _ = password::verify_password(login_secret, &self.pepper, &self.dummy_hash);
                false
            }
        };
        if !ok {
            return Err(login_failed());
        }
        jwt::issue_token(&self.jwt_secret, username, TOKEN_TTL_SECS, now)
    }

    /// Kiem tra token, tra ve ten nguoi dung. Dung cho moi API can dang nhap.
    pub fn authenticate(&self, token: &str, now: UnixSecs) -> Result<String> {
        let claims = jwt::verify_token(&self.jwt_secret, token, now)?;
        // Token hop le nhung nguoi dung khong con trong kho (vi du tep du lieu bi thay) -> tu choi.
        if self.store.get_user(&claims.sub).is_err() {
            return Err(Error::Auth("token khong hop le hoac da het han".into()));
        }
        Ok(claims.sub)
    }
}
