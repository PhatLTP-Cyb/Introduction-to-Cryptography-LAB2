//! NV1: boc (wrap) khoa ghi chu bang khoa chu, de server luu ma khong doc duoc.
//!
//! Dung chung cho hai viec: boc bang `master_key` (ghi chu ca nhan) va boc bang
//! khoa phien E2E (NV4, ghi chu gui cho nguoi khac).
#![allow(unused_variables)] // TODO(NV1): bo dong nay khi cai xong

use crate::{not_implemented, Key, Result};

/// Boc `note_key` bang `wrapping_key`. `note_id` gan vao AAD de khoa boc cua
/// ghi chu nay khong dung duoc cho ghi chu khac.
pub fn wrap_key(wrapping_key: &Key, note_key: &Key, note_id: &str) -> Result<Vec<u8>> {
    // TODO(NV1): co the tai su dung aead::encrypt.
    not_implemented!("keywrap::wrap_key");
}

/// Go boc. Sai khoa hoac sai `note_id` phai tra ve `Error::Crypto`.
pub fn unwrap_key(wrapping_key: &Key, wrapped: &[u8], note_id: &str) -> Result<Key> {
    not_implemented!("keywrap::unwrap_key");
}
