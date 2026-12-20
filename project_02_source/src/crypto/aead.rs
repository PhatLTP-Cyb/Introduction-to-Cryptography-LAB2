//! NV1: ma hoa ghi chu bang AES-256-GCM (AEAD: vua bi mat vua toan ven).
//!
//! Dinh dang blob: `version (1 byte, 0x01) || nonce (12 byte) || ciphertext || tag (16 byte)`.
//! Byte phien ban duoc gan vao dau AAD cua AES-256-GCM: `[BLOB_VERSION] || aad`.
//! Moi ghi chu dung mot khoa rieng; moi lan ma hoa dung nonce moi.

use aes_gcm::{
    aead::{array::Array, Aead, KeyInit, Payload},
    Aes256Gcm,
};
use zeroize::Zeroizing;

use crate::{Error, Key, Result};

pub const BLOB_VERSION: u8 = 1;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

const VERSION_LEN: usize = 1;
const HEADER_LEN: usize = VERSION_LEN + NONCE_LEN;
const MIN_BLOB_LEN: usize = HEADER_LEN + TAG_LEN;

fn build_cipher(key: &Key) -> Result<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key).map_err(|_| Error::Crypto("khoa AES-256 sai do dai".into()))
}

fn versioned_aad(caller_aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(VERSION_LEN + caller_aad.len());
    out.push(BLOB_VERSION);
    out.extend_from_slice(caller_aad);
    out
}

/// Sinh khoa ghi chu 256 bit tu bo sinh ngau nhien cua he dieu hanh.
pub fn generate_note_key() -> Result<Key> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *key)
        .map_err(|e| Error::Crypto(format!("khong sinh duoc khoa ngau nhien: {e}")))?;
    Ok(*key)
}

/// Ma hoa `plaintext`. `aad` (vi du note_id) duoc ghep sau `BLOB_VERSION` va xac thuc
/// nhung khong ma hoa, de blob cua ghi chu nay khong the bi doi sang ghi chu khac.
pub fn encrypt(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| Error::Crypto(format!("khong sinh duoc nonce ngau nhien: {e}")))?;

    let cipher = build_cipher(key)?;
    let nonce = Array(nonce_bytes);
    let aad_with_version = versioned_aad(aad);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad_with_version,
            },
        )
        .map_err(|_| Error::Crypto("ma hoa AES-256-GCM that bai".into()))?;

    let mut blob = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    blob.push(BLOB_VERSION);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Giai ma blob do `encrypt` tao ra. Blob ngan hon 29 byte, sai byte phien ban,
/// sai khoa, sai `aad` hoac blob bi sua deu tra `Error::Crypto`, khong tra ve du lieu nao.
pub fn decrypt(key: &Key, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < MIN_BLOB_LEN {
        return Err(Error::Crypto("blob qua ngan".into()));
    }
    if blob[0] != BLOB_VERSION {
        return Err(Error::Crypto("phien ban blob khong hop le".into()));
    }

    let (nonce_slice, ciphertext) = blob[VERSION_LEN..].split_at(NONCE_LEN);
    let nonce_bytes: [u8; NONCE_LEN] = nonce_slice
        .try_into()
        .map_err(|_| Error::Crypto("nonce sai do dai".into()))?;

    let cipher = build_cipher(key)?;
    let nonce = Array(nonce_bytes);
    let aad_with_version = versioned_aad(aad);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad_with_version,
            },
        )
        .map_err(|_| Error::Crypto("giai ma hoac xac thuc that bai".into()))
}
