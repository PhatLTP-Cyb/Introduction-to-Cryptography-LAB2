//! NV1: ma hoa ghi chu bang AES-256-GCM (AEAD: vua bi mat vua toan ven).
//!
//! Dinh dang blob: `nonce (12 byte) || ciphertext || tag (16 byte)`.
//! Moi ghi chu dung mot khoa rieng; moi lan ma hoa dung nonce moi.

use aes_gcm::{
    aead::{array::Array, Aead, KeyInit, Payload},
    Aes256Gcm,
};

use crate::{Error, Key, Result};

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// Sinh khoa ghi chu 256 bit tu bo sinh ngau nhien cua he dieu hanh.
pub fn generate_note_key() -> Result<Key> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key)
        .map_err(|e| Error::Crypto(format!("khong sinh duoc khoa ngau nhien: {e}")))?;
    Ok(key)
}

/// Ma hoa `plaintext`. `aad` (vi du note_id) duoc xac thuc nhung khong ma hoa,
/// de blob cua ghi chu nay khong the bi doi sang ghi chu khac.
pub fn encrypt(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| Error::Crypto(format!("khong sinh duoc nonce ngau nhien: {e}")))?;

    let cipher = Aes256Gcm::new(&Array(*key));
    let nonce = Array(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("ma hoa AES-256-GCM that bai".into()))?;

    let mut blob = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Giai ma blob do `encrypt` tao ra. Sai khoa, sai `aad` hoac blob bi sua
/// deu phai tra ve `Error::Crypto`, khong tra ve du lieu nao.
pub fn decrypt(key: &Key, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::Crypto("blob qua ngan".into()));
    }

    let (nonce_slice, ciphertext) = blob.split_at(NONCE_LEN);
    let nonce_bytes: [u8; NONCE_LEN] = nonce_slice
        .try_into()
        .map_err(|_| Error::Crypto("nonce sai do dai".into()))?;

    let cipher = Aes256Gcm::new(&Array(*key));
    let nonce = Array(nonce_bytes);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("giai ma hoac xac thuc that bai".into()))
}
