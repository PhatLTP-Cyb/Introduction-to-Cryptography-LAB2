//! NV3: chia se ghi chu qua link tam thoi.
//!
//! Y tuong: server giu *quy tac truy cap* (het han, so luot, thu hoi); khoa giai ma
//! nam trong phan `#fragment` cua URL, trinh duyet/client khong gui phan nay len server.
//! Vi vay server thuc thi duoc han dung nhung van khong doc duoc ghi chu.
//!
//! Link co dang: `http://host:port/s/<token>#<khoa ghi chu base64url>`

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use zeroize::Zeroizing;

use crate::{Error, Key, Result, UnixSecs};

const TOKEN_BYTES: usize = 16;
const TOKEN_MAX_LEN: usize = 64;
const KEY_B64_LEN: usize = 43;
const PATH_MARK: &str = "/s/";

/// Ban ghi chia se do server luu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareRecord {
    pub token: String,
    pub note_id: String,
    pub owner: String,
    /// Truy cap duoc khi `now < expires_at`; dung bang `expires_at` la da het han.
    pub expires_at: UnixSecs,
    /// `None` = khong gioi han luot.
    pub max_views: Option<u32>,
    pub views: u32,
    pub revoked: bool,
    /// Neu true, nguoi mo link phai dang nhap (header Authorization) moi doc duoc.
    /// Chi co nghia o tang HTTP; check_access khong doi.
    pub require_auth: bool,
}

fn invalid(msg: &str) -> Error {
    Error::Invalid(msg.to_string())
}

fn is_valid_token(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= TOKEN_MAX_LEN
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Token ngau nhien 128 bit, ma hoa base64url khong dem (22 ky tu).
pub fn new_share_token() -> Result<String> {
    let mut raw = Zeroizing::new([0u8; TOKEN_BYTES]);
    getrandom::fill(&mut *raw)
        .map_err(|_| Error::Crypto("khong sinh duoc token ngau nhien".into()))?;
    Ok(URL_SAFE_NO_PAD.encode(&*raw))
}

/// Ghep URL. Khoa ghi chu dat SAU dau `#`, khong bao gio nam trong duong dan.
pub fn build_url(base: &str, token: &str, note_key: &Key) -> Result<String> {
    let base = base.trim_end_matches('/');
    if base.is_empty() || base.contains(['#', '?']) || base.chars().any(char::is_whitespace) {
        return Err(invalid("base URL khong hop le"));
    }
    if !is_valid_token(token) {
        return Err(invalid("token khong hop le"));
    }
    let encoded_key = Zeroizing::new(URL_SAFE_NO_PAD.encode(note_key));
    Ok(format!("{base}{PATH_MARK}{token}#{}", encoded_key.as_str()))
}

/// Tach URL thanh `(token, khoa)`. URL thieu `#`, sai do dai khoa hoac sai base64
/// phai tra ve `Error::Invalid`. Thong bao loi khong chua khoa.
pub fn parse_url(url: &str) -> Result<(String, Key)> {
    let (path, fragment) = url
        .split_once('#')
        .ok_or_else(|| invalid("URL thieu phan #khoa"))?;
    if fragment.contains('#') {
        return Err(invalid("URL co nhieu dau #"));
    }
    if path.contains('?') {
        return Err(invalid("URL khong duoc co query"));
    }
    let idx = path
        .rfind(PATH_MARK)
        .ok_or_else(|| invalid("URL sai dang duong dan /s/<token>"))?;
    if path[..idx].is_empty() {
        return Err(invalid("URL thieu base"));
    }
    let token = &path[idx + PATH_MARK.len()..];
    if !is_valid_token(token) {
        return Err(invalid("token trong URL khong hop le"));
    }
    if fragment.len() != KEY_B64_LEN {
        return Err(invalid("khoa trong URL sai do dai"));
    }
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(fragment)
            .map_err(|_| invalid("khoa trong URL sai base64url"))?,
    );
    let mut key: Key = [0u8; 32];
    if decoded.len() != key.len() {
        return Err(invalid("khoa trong URL sai do dai"));
    }
    key.copy_from_slice(&decoded);
    let reencoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(key));
    if reencoded.as_str() != fragment {
        return Err(invalid("khoa trong URL khong o dang chuan"));
    }
    Ok((token.to_string(), key))
}

/// Kiem tra mot lan truy cap va, neu hop le, tang `views`.
/// Thu tu kiem tra: thu hoi -> het han -> het luot.
/// Loi tra ve: `Revoked`, `Expired`, `ViewLimit`. Truy cap bi tu choi khong doi `views`.
pub fn check_access(rec: &mut ShareRecord, now: UnixSecs) -> Result<()> {
    if rec.revoked {
        return Err(Error::Revoked);
    }
    if now >= rec.expires_at {
        return Err(Error::Expired);
    }
    if let Some(max) = rec.max_views {
        if rec.views >= max {
            return Err(Error::ViewLimit);
        }
    }
    rec.views = rec.views.checked_add(1).ok_or(Error::ViewLimit)?;
    Ok(())
}
