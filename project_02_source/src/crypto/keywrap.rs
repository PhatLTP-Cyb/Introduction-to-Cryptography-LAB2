//! NV1: boc (wrap) khoa ghi chu bang khoa chu, de server luu ma khong doc duoc.
//!
//! Dung chung cho hai viec: boc bang `master_key` (ghi chu ca nhan) va boc bang
//! khoa phien E2E (NV4, ghi chu gui cho nguoi khac).
//! Ban boc dai co dinh 61 byte (`1B version || 12B nonce || 32B ciphertext || 16B tag`).

use zeroize::Zeroizing;

use crate::{crypto::aead, Error, Key, Result};

const WRAPPED_KEY_LEN: usize = 1 + aead::NONCE_LEN + 32 + aead::TAG_LEN;

fn keywrap_aad(note_id: &str) -> String {
    format!("keywrap:{note_id}")
}

/// Boc `note_key` bang `wrapping_key`. `note_id` gan vao AAD de khoa boc cua
/// ghi chu nay khong dung duoc cho ghi chu khac.
pub fn wrap_key(wrapping_key: &Key, note_key: &Key, note_id: &str) -> Result<Vec<u8>> {
    let aad = keywrap_aad(note_id);
    aead::encrypt(wrapping_key, note_key, aad.as_bytes())
}

/// Go boc. Sai do dai, sai khoa hoac sai `note_id` phai tra ve `Error::Crypto`.
pub fn unwrap_key(wrapping_key: &Key, wrapped: &[u8], note_id: &str) -> Result<Key> {
    if wrapped.len() != WRAPPED_KEY_LEN {
        return Err(Error::Crypto("ban boc khoa sai do dai".into()));
    }

    let aad = keywrap_aad(note_id);
    let raw = Zeroizing::new(aead::decrypt(wrapping_key, wrapped, aad.as_bytes())?);
    if raw.len() != 32 {
        return Err(Error::Crypto(
            "khoa go boc khong dung do dai 32 byte".into(),
        ));
    }

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw);
    Ok(*key)
}
