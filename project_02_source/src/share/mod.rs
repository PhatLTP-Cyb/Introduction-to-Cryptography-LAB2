//! NV3: chia se ghi chu qua link tam thoi.
//!
//! Y tuong: server giu *quy tac truy cap* (het han, so luot, thu hoi); khoa giai ma
//! nam trong phan `#fragment` cua URL, trinh duyet/client khong gui phan nay len server.
//! Vi vay server thuc thi duoc han dung nhung van khong doc duoc ghi chu.
//!
//! Link co dang: `http://host:port/s/<token>#<khoa ghi chu base64url>`
#![allow(unused_variables)] // TODO(NV3): bo dong nay khi cai xong

use crate::{not_implemented, Key, Result, UnixSecs};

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
}

/// Token ngau nhien 128 bit, ma hoa base64url khong dem (22 ky tu).
pub fn new_share_token() -> Result<String> {
    not_implemented!("share::new_share_token");
}

/// Ghep URL. Khoa ghi chu dat SAU dau `#`, khong bao gio nam trong duong dan.
pub fn build_url(base: &str, token: &str, note_key: &Key) -> Result<String> {
    not_implemented!("share::build_url");
}

/// Tach URL thanh `(token, khoa)`. URL thieu `#`, sai do dai khoa hoac sai base64
/// phai tra ve `Error::Invalid`.
pub fn parse_url(url: &str) -> Result<(String, Key)> {
    not_implemented!("share::parse_url");
}

/// Kiem tra mot lan truy cap va, neu hop le, tang `views`.
/// Thu tu kiem tra: thu hoi -> het han -> het luot.
/// Loi tra ve: `Revoked`, `Expired`, `ViewLimit`.
pub fn check_access(rec: &mut ShareRecord, now: UnixSecs) -> Result<()> {
    // TODO(NV3): luot tru di chi khi truy cap thanh cong.
    not_implemented!("share::check_access");
}
