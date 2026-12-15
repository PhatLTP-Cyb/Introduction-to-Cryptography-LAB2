//! NV4: ma hoa dau-cuoi giua hai nguoi dung bang trao doi khoa Diffie-Hellman.
//!
//! Luong de xuat (kieu ECIES): moi nguoi dung co mot cap khoa X25519 lau dai, khoa
//! cong khai luu tren server. Alice muon gui ghi chu cho Bob:
//! 1. Alice sinh cap khoa *tam thoi*, tinh DH(tam thoi_A, cong_khai_B);
//! 2. HKDF ra khoa phien; boc khoa ghi chu bang khoa phien (`crypto::keywrap`);
//! 3. Gui (cong_khai_tam_thoi_A, khoa da boc) len server;
//! 4. Bob tinh DH(bi_mat_B, cong_khai_tam_thoi_A) ra cung khoa phien va go boc.
//! Khoa tam thoi va khoa phien bi xoa khoi bo nho sau khi dung (`zeroize`).
//!
//! Luu y de bao cao: DH thuan khong xac thuc, server co the thay khoa cong khai
//! (tan cong man-in-the-middle). Giam nhe bang dau van tay khoa (`fingerprint`):
//! hai nguoi doi chieu qua kenh khac.
#![allow(unused_variables)] // TODO(NV4): bo dong nay khi cai xong

use crate::{not_implemented, Key, Result};

pub type PublicKey = [u8; 32];

/// Sinh cap khoa X25519: `(bi_mat, cong_khai)`.
pub fn generate_keypair() -> Result<(Key, PublicKey)> {
    not_implemented!("e2e::generate_keypair");
}

/// Tinh khoa phien: HKDF(DH(my_secret, peer_public)) voi `context`
/// (vi du `note_id` va hai ten nguoi dung) lam `info`, de moi lan chia se mot khoa rieng.
/// Phai tu choi khoa cong khai bac thap (ket qua DH toan 0).
pub fn derive_session_key(my_secret: &Key, peer_public: &PublicKey, context: &[u8]) -> Result<Key> {
    not_implemented!("e2e::derive_session_key");
}

/// Dau van tay de nguoi dung doi chieu bang mat, vi du SHA-256 cat 16 byte,
/// in dang hex nhom 4 ky tu.
pub fn fingerprint(public: &PublicKey) -> Result<String> {
    not_implemented!("e2e::fingerprint");
}
