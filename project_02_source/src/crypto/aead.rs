//! NV1: ma hoa ghi chu bang AES-256-GCM (AEAD: vua bi mat vua toan ven).
//!
//! Dinh dang blob: `nonce (12 byte) || ciphertext || tag (16 byte)`.
//! Moi ghi chu dung mot khoa rieng; moi lan ma hoa dung nonce moi.
#![allow(unused_variables)] // TODO(NV1): bo dong nay khi cai xong

use crate::{not_implemented, Key, Result};

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// Sinh khoa ghi chu 256 bit tu bo sinh ngau nhien cua he dieu hanh.
pub fn generate_note_key() -> Result<Key> {
    // TODO(NV1): dung getrandom, khong dung rand()/seed theo thoi gian.
    not_implemented!("aead::generate_note_key");
}

/// Ma hoa `plaintext`. `aad` (vi du note_id) duoc xac thuc nhung khong ma hoa,
/// de blob cua ghi chu nay khong the bi doi sang ghi chu khac.
pub fn encrypt(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    // TODO(NV1): nonce ngau nhien 12 byte moi lan, ghep truoc ciphertext.
    not_implemented!("aead::encrypt");
}

/// Giai ma blob do `encrypt` tao ra. Sai khoa, sai `aad` hoac blob bi sua
/// deu phai tra ve `Error::Crypto`, khong tra ve du lieu nao.
pub fn decrypt(key: &Key, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    // TODO(NV1): kiem tra do dai toi thieu truoc khi cat nonce.
    not_implemented!("aead::decrypt");
}
