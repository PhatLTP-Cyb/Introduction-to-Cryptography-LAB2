//! NV4: ma hoa dau-cuoi giua hai nguoi dung bang trao doi khoa Diffie-Hellman.
//!
//! Luong de xuat (kieu ECIES): moi nguoi dung co mot cap khoa X25519 lau dai, khoa
//! cong khai luu tren server. Alice muon gui ghi chu cho Bob:
//! 1. Alice sinh cap khoa *tam thoi*, tinh DH(tam thoi_A, cong_khai_B);
//! 2. HKDF ra khoa phien; boc khoa ghi chu bang khoa phien (`crypto::keywrap`);
//! 3. Gui (cong_khai_tam_thoi_A, khoa da boc) len server;
//! 4. Bob tinh DH(bi_mat_B, cong_khai_tam_thoi_A) ra cung khoa phien va go boc.
//!
//! Khoa tam thoi va khoa phien bi xoa khoi bo nho sau khi dung (`zeroize`).
//!
//! Luu y de bao cao: DH thuan khong xac thuc, server co the thay khoa cong khai
//! (tan cong man-in-the-middle). Giam nhe bang dau van tay khoa (`fingerprint`):
//! hai nguoi doi chieu qua kenh khac.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{crypto::keywrap, Error, Key, Result};

pub type PublicKey = [u8; 32];

const HKDF_INFO_PREFIX: &[u8] = b"securenotes-v1-e2e";
const FINGERPRINT_BYTES: usize = 16;
const IDENTITY_WRAP_PREFIX: &str = "e2e-identity:";

/// Sinh cap khoa X25519: `(bi_mat, cong_khai)`.
pub fn generate_keypair() -> Result<(Key, PublicKey)> {
    let mut raw_secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *raw_secret)
        .map_err(|e| Error::Crypto(format!("khong sinh duoc khoa X25519: {e}")))?;

    let secret = StaticSecret::from(*raw_secret);
    let public = X25519PublicKey::from(&secret);
    Ok((secret.to_bytes(), public.to_bytes()))
}

/// Tao chuoi byte ngu canh cho `derive_session_key` (dung chung voi NV5).
///
/// Dinh dang nhi phan: voi moi truong theo thu tu `note_id`, `sender`, `recipient`,
/// ghi do dai byte UTF-8 bang 4 byte big-endian (`u32`) roi toi noi dung truong do:
/// `len(note_id)_be4 || note_id || len(sender)_be4 || sender || len(recipient)_be4 || recipient`.
/// Panic neu mot truong dai hon u32::MAX byte (khong xay ra voi id va ten nguoi dung thuc te).
pub fn make_context(note_id: &str, sender: &str, recipient: &str) -> Vec<u8> {
    let total_len = 12 + note_id.len() + sender.len() + recipient.len();
    let mut out = Vec::with_capacity(total_len);
    for field in [note_id, sender, recipient] {
        let len = u32::try_from(field.len()).expect("truong context vuot qua u32::MAX byte");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

/// Sap xep hai khoa cong khai theo thu tu byte tang dan de hai phia tao cung `info`.
fn sort_public_keys<'a>(a: &'a PublicKey, b: &'a PublicKey) -> (&'a PublicKey, &'a PublicKey) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

/// Tinh khoa phien: HKDF-SHA256(salt=None, ikm=DH(my_secret, peer_public)) voi `info` gom
/// `b"securenotes-v1-e2e" || min(pk_a, pk_b) || max(pk_a, pk_b) || len(context)_be4 || context`.
/// Tu choi khoa cong khai bac thap (`!was_contributory()`).
pub fn derive_session_key(my_secret: &Key, peer_public: &PublicKey, context: &[u8]) -> Result<Key> {
    let secret = StaticSecret::from(*my_secret);
    let my_public = X25519PublicKey::from(&secret).to_bytes();
    let peer = X25519PublicKey::from(*peer_public);
    let shared = secret.diffie_hellman(&peer);

    if !shared.was_contributory() {
        return Err(Error::Crypto(
            "khoa cong khai bac thap (ket qua DH khong dong gop)".into(),
        ));
    }

    let ctx_len_be = u32::try_from(context.len())
        .map_err(|_| Error::Crypto("do dai context vuot qua gioi han u32".into()))?
        .to_be_bytes();
    let (pk_first, pk_second) = sort_public_keys(&my_public, peer_public);

    let shared_bytes = Zeroizing::new(shared.to_bytes());
    let hkdf = Hkdf::<Sha256>::new(None, &*shared_bytes);
    let mut session_key = Zeroizing::new([0u8; 32]);
    hkdf.expand_multi_info(
        &[HKDF_INFO_PREFIX, pk_first, pk_second, &ctx_len_be, context],
        &mut *session_key,
    )
    .map_err(|e| Error::Crypto(format!("HKDF expand khoa phien that bai: {e}")))?;

    Ok(*session_key)
}

/// Dau van tay de nguoi dung doi chieu bang mat: SHA-256 cat 16 byte,
/// in dang hex nhom 4 ky tu cach nhau bang dau cach.
pub fn fingerprint(public: &PublicKey) -> Result<String> {
    let digest = Sha256::digest(public);
    let groups: Vec<String> = digest[..FINGERPRINT_BYTES]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[hi, lo]| format!("{hi:02x}{lo:02x}"))
        .collect();
    Ok(groups.join(" "))
}

/// Dung `note_id` tach mien cho khoa bi mat X25519 lau dai (`e2e-identity:<username>`).
fn identity_wrap_id(username: &str) -> Result<String> {
    if username.is_empty() {
        return Err(Error::Invalid("ten nguoi dung khong duoc rong".into()));
    }
    Ok(format!("{IDENTITY_WRAP_PREFIX}{username}"))
}

/// Boc khoa bi mat X25519 lau dai bang `master_key` qua `crypto::keywrap::wrap_key`.
///
/// Khoa nay chi duoc boc bang `master_key` va dung `note_id = "e2e-identity:<username>"`
/// (AAD o tang `keywrap` la `"keywrap:e2e-identity:<username>"`).
/// Viec tach mien voi khoa ghi chu dua vao quy tac id ghi chu cua server khong chua
/// dau `':'` (`valid_note_id` trong `server/http.rs`); neu quy tac nay doi thi phai
/// doi thiet ke. Tra `Error::Invalid` neu `username` rong.
pub fn wrap_identity_secret(
    master_key: &Key,
    identity_secret: &Key,
    username: &str,
) -> Result<Vec<u8>> {
    let wrap_id = identity_wrap_id(username)?;
    keywrap::wrap_key(master_key, identity_secret, &wrap_id)
}

/// Go boc khoa bi mat X25519 lau dai da boc bang `master_key` qua `crypto::keywrap::unwrap_key`.
///
/// Gia tri `Key` tra ve la mang `[u8; 32]` tran; ben goi phai goi `zeroize()` sau khi
/// su dung. Khoa nay chi duoc boc bang `master_key`; tach mien voi khoa ghi chu dua vao
/// quy tac id ghi chu cua server khong chua dau `':'` (`valid_note_id` trong `server/http.rs`),
/// neu quy tac nay doi thi phai doi thiet ke. Tra `Error::Invalid` neu `username` rong.
pub fn unwrap_identity_secret(master_key: &Key, wrapped: &[u8], username: &str) -> Result<Key> {
    let wrap_id = identity_wrap_id(username)?;
    let secret = Zeroizing::new(keywrap::unwrap_key(master_key, wrapped, &wrap_id)?);
    Ok(*secret)
}
