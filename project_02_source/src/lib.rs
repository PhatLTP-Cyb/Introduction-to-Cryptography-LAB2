//! Lab 02: ung dung chia se ghi chu bao mat.
//!
//! | Module        | Nhiem vu | Noi dung |
//! |---------------|----------|----------|
//! | `crypto`      | NV1      | AES-256-GCM, KDF tu mat khau, boc khoa |
//! | `auth`, `server` | NV2   | Argon2id + pepper, JWT, server va kho luu tru |
//! | `share`       | NV3      | Link tam thoi: token, het han, luot truy cap, thu hoi |
//! | `e2e`         | NV4      | X25519 + HKDF, khoa phien, dau van tay khoa |
//! | `client`      | NV5      | Giao dien dong lenh va goi API |
//!
//! Chi tiet thiet ke: `../TongQuan_DoAn.md`. Phan cong: `../PhanCongCongViec.md`.

pub mod auth;
pub mod client;
pub mod crypto;
pub mod e2e;
pub mod error;
pub mod server;
pub mod share;

pub use error::{Error, Result};

/// Khoa 256 bit dung cho AES-256-GCM, khoa phien, khoa chu (master key).
pub type Key = [u8; 32];

/// Thoi diem tinh bang giay Unix. Cac ham nhan `now` tu ngoai vao
/// de test duoc truong hop het han ma khong phai cho that.
pub type UnixSecs = u64;
