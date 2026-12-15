//! NV1: kiem thu ma hoa/giai ma va bao ve khoa (de 2.1: "Ma hoa/giai ma").
#[macro_use]
mod test_util;

use securenotes::crypto::{aead, kdf, keywrap};
use securenotes::Error;

#[test]
fn aead_round_trip() {
    let key = need!(aead::generate_note_key(), "generate_note_key");
    for msg in [&b""[..], b"x", b"ghi chu tieng Viet co dau", &[0u8; 100_000]] {
        let blob = need!(aead::encrypt(&key, msg, b"note-1"), "encrypt");
        assert_eq!(aead::decrypt(&key, &blob, b"note-1").unwrap(), msg);
    }
}

#[test]
fn ciphertext_hides_plaintext_and_has_overhead() {
    let key = need!(aead::generate_note_key(), "generate_note_key");
    let msg = b"noi dung bi mat noi dung bi mat";
    let blob = need!(aead::encrypt(&key, msg, b"n"), "encrypt");
    assert_eq!(blob.len(), aead::NONCE_LEN + msg.len() + aead::TAG_LEN);
    assert!(!blob.windows(msg.len()).any(|w| w == msg), "ban ro lo trong blob");
}

#[test]
fn nonce_is_fresh_each_time() {
    let key = need!(aead::generate_note_key(), "generate_note_key");
    let a = need!(aead::encrypt(&key, b"same", b"n"), "encrypt");
    let b = need!(aead::encrypt(&key, b"same", b"n"), "encrypt");
    assert_ne!(a, b, "cung khoa, cung ban ro phai ra blob khac nhau");
    assert_ne!(a[..aead::NONCE_LEN], b[..aead::NONCE_LEN], "nonce bi dung lai");
}

#[test]
fn every_note_gets_its_own_key() {
    let a = need!(aead::generate_note_key(), "generate_note_key");
    let b = need!(aead::generate_note_key(), "generate_note_key");
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 32]);
}

#[test]
fn tampering_is_detected() {
    let key = need!(aead::generate_note_key(), "generate_note_key");
    let blob = need!(aead::encrypt(&key, b"hello world", b"n"), "encrypt");
    // Sua tung byte mot (nonce, ciphertext, tag): khong byte nao duoc phep lot qua.
    for i in 0..blob.len() {
        let mut bad = blob.clone();
        bad[i] ^= 1;
        assert!(matches!(aead::decrypt(&key, &bad, b"n"), Err(Error::Crypto(_))), "byte {i} sua ma van giai ma duoc");
    }
    // Cat ngan.
    assert!(aead::decrypt(&key, &blob[..blob.len() - 1], b"n").is_err());
    assert!(aead::decrypt(&key, &blob[..5], b"n").is_err(), "blob ngan hon nonce khong duoc panic");
    assert!(aead::decrypt(&key, &[], b"n").is_err());
}

#[test]
fn wrong_key_or_wrong_aad_fails() {
    let k1 = need!(aead::generate_note_key(), "generate_note_key");
    let k2 = need!(aead::generate_note_key(), "generate_note_key");
    let blob = need!(aead::encrypt(&k1, b"secret", b"note-1"), "encrypt");
    assert!(aead::decrypt(&k2, &blob, b"note-1").is_err(), "sai khoa");
    assert!(aead::decrypt(&k1, &blob, b"note-2").is_err(), "sai AAD: blob khong duoc doi sang ghi chu khac");
}

#[test]
fn kdf_is_deterministic_and_separates_login_from_master() {
    let salt = need!(kdf::generate_salt(), "generate_salt");
    let (login1, master1) = need!(kdf::derive_login_and_master("mat-khau-1", &salt), "derive");
    let (login2, master2) = kdf::derive_login_and_master("mat-khau-1", &salt).unwrap();
    assert_eq!((login1, master1), (login2, master2), "cung dau vao phai ra cung ket qua");
    assert_ne!(login1, master1, "login_secret va master_key phai doc lap, neu khong server tinh ra master_key");

    let (login3, _) = kdf::derive_login_and_master("mat-khau-2", &salt).unwrap();
    assert_ne!(login1, login3, "khac mat khau");
    let other_salt = kdf::generate_salt().unwrap();
    let (login4, _) = kdf::derive_login_and_master("mat-khau-1", &other_salt).unwrap();
    assert_ne!(login1, login4, "khac salt");
    assert_ne!(salt, other_salt);
}

#[test]
fn keywrap_round_trip_and_binding() {
    let master = need!(aead::generate_note_key(), "generate_note_key");
    let note_key = aead::generate_note_key().unwrap();
    let wrapped = need!(keywrap::wrap_key(&master, &note_key, "note-1"), "wrap_key");
    assert_ne!(&wrapped[..], &note_key[..]);
    assert_eq!(keywrap::unwrap_key(&master, &wrapped, "note-1").unwrap(), note_key);

    let other = aead::generate_note_key().unwrap();
    assert!(keywrap::unwrap_key(&other, &wrapped, "note-1").is_err(), "sai khoa boc");
    assert!(keywrap::unwrap_key(&master, &wrapped, "note-2").is_err(), "sai note_id");
}
