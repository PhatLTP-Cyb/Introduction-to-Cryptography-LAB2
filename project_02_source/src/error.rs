//! Loi dung chung cho ca du an.
//!
//! `Error::NotImplemented` la cach khung bao "ham nay chua cai":
//! bo test in `CHUA CAI: <ten ham>` thay vi bao sai.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Ham chua cai. Xoa dong `not_implemented!` khi cai xong.
    NotImplemented(&'static str),
    /// Loi ma hoa/giai ma (sai khoa, du lieu bi sua, nonce sai do dai...).
    Crypto(String),
    /// Loi xac thuc (sai mat khau, token sai/het han).
    Auth(String),
    /// Du lieu dau vao khong hop le (URL sai dinh dang, ten rong...).
    Invalid(String),
    NotFound,
    /// Trung (vi du ten dang nhap da ton tai).
    Conflict,
    /// Link chia se da het han.
    Expired,
    /// Link chia se da bi thu hoi.
    Revoked,
    /// Link chia se da het luot truy cap.
    ViewLimit,
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotImplemented(n) => write!(f, "CHUA CAI: {n}"),
            Error::Crypto(m) => write!(f, "loi ma hoa: {m}"),
            Error::Auth(m) => write!(f, "loi xac thuc: {m}"),
            Error::Invalid(m) => write!(f, "du lieu khong hop le: {m}"),
            Error::NotFound => write!(f, "khong tim thay"),
            Error::Conflict => write!(f, "da ton tai"),
            Error::Expired => write!(f, "link da het han"),
            Error::Revoked => write!(f, "link da bi thu hoi"),
            Error::ViewLimit => write!(f, "link da het luot truy cap"),
        }
    }
}

impl std::error::Error for Error {}

/// Dung trong than ham chua cai: `not_implemented!("aead::encrypt");`
#[macro_export]
macro_rules! not_implemented {
    ($name:expr) => {
        return Err($crate::error::Error::NotImplemented($name))
    };
}
