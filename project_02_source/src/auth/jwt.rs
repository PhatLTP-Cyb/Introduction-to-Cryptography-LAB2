//! NV2: token phien lam viec (JWT).
//!
//! Token song ngan (goi y 15 phut). `now` truyen tu ngoai vao de test het han
//! ma khong phai cho that.
//!
//! Thuat toan co dinh la HS256 (HMAC-SHA256): server vua ky vua kiem tra nen khong can
//! khoa bat doi xung. Bo kiem tra chi chap nhan dung HS256, nen token tu khai `alg: none`
//! hoac doi sang thuat toan khac deu bi tu choi truoc khi doc den phan noi dung.

use std::collections::HashSet;

use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

use crate::{Error, Result, UnixSecs};

/// Thuat toan duy nhat duoc dung va duoc chap nhan.
const ALG: Algorithm = Algorithm::HS256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    /// Ten nguoi dung.
    pub sub: String,
    /// Thoi diem het han (giay Unix).
    pub exp: UnixSecs,
}

/// Dang JSON cua phan payload. Tach rieng de `Claims` (hop dong `pub`) khong phu thuoc serde.
#[derive(Serialize, Deserialize)]
struct WireClaims {
    sub: String,
    exp: UnixSecs,
}

/// Mot thong bao chung cho moi loi token: khong cho ke tan cong biet token sai o dau.
fn bad_token() -> Error {
    Error::Auth("token khong hop le hoac da het han".into())
}

/// Cap token cho `username`, het han sau `ttl_secs` giay ke tu `now`.
pub fn issue_token(secret: &[u8], username: &str, ttl_secs: u64, now: UnixSecs) -> Result<String> {
    if secret.is_empty() {
        return Err(Error::Invalid("khoa JWT rong".into()));
    }
    if username.is_empty() {
        return Err(Error::Invalid("ten nguoi dung rong".into()));
    }
    let exp = now
        .checked_add(ttl_secs)
        .ok_or_else(|| Error::Invalid("thoi han token qua lon".into()))?;
    let key =
        EncodingKey::from_secret(secret).map_err(|e| Error::Crypto(format!("khoa JWT: {e}")))?;
    let claims = WireClaims {
        sub: username.to_string(),
        exp,
    };
    encode(&Header::new(ALG), &claims, &key).map_err(|e| Error::Crypto(format!("ky JWT: {e}")))
}

/// Kiem tra chu ky va han dung. Token bi sua, sai khoa hoac het han
/// deu tra ve `Error::Auth`.
pub fn verify_token(secret: &[u8], token: &str, now: UnixSecs) -> Result<Claims> {
    let key = DecodingKey::from_secret(secret).map_err(|_| bad_token())?;

    let mut validation = Validation::new(ALG);
    // Thu vien tu kiem tra `exp` theo dong ho he thong; tat di va kiem tra theo `now`
    // truyen vao ben duoi, de test va server dung cung mot moc thoi gian.
    validation.validate_exp = false;
    validation.leeway = 0;
    validation.required_spec_claims = HashSet::from(["exp".to_string(), "sub".to_string()]);

    let data = decode::<WireClaims>(token, &key, &validation).map_err(|_| bad_token())?;
    let claims = data.claims;

    // `now == exp` tinh la da het han, giong quy uoc cua link chia se.
    if now >= claims.exp || claims.sub.is_empty() {
        return Err(bad_token());
    }
    Ok(Claims {
        sub: claims.sub,
        exp: claims.exp,
    })
}
