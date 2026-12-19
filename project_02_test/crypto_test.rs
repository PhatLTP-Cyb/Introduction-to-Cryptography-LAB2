//! NV1: kiem thu ma hoa/giai ma va bao ve khoa (de 2.1: "Ma hoa/giai ma").
#[macro_use]
mod test_util;

use std::collections::HashSet;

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

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn empty_plaintext_round_trip() {
    let key = aead::generate_note_key().expect("generate_note_key");
    let blob = aead::encrypt(&key, b"", b"empty-note").expect("encrypt empty");
    assert_eq!(blob.len(), aead::NONCE_LEN + aead::TAG_LEN);
    let plain = aead::decrypt(&key, &blob, b"empty-note").expect("decrypt empty");
    assert!(plain.is_empty());
}

#[test]
fn multi_megabyte_file_round_trip() {
    let key = aead::generate_note_key().expect("generate_note_key");
    let data: Vec<u8> = (0..(4 * 1024 * 1024)).map(|i| (i % 256) as u8).collect();
    let blob = aead::encrypt(&key, &data, b"large-note").expect("encrypt 4 MiB");
    assert_eq!(blob.len(), aead::NONCE_LEN + data.len() + aead::TAG_LEN);
    let plain = aead::decrypt(&key, &blob, b"large-note").expect("decrypt 4 MiB");
    assert_eq!(plain, data);
}

#[test]
fn short_or_truncated_blobs_are_rejected_without_panic() {
    let key = aead::generate_note_key().expect("generate_note_key");
    for len in [0usize, 1, 11, 12, 27, 28] {
        let zeros = vec![0u8; len];
        assert!(
            matches!(aead::decrypt(&key, &zeros, b"aad"), Err(Error::Crypto(_))),
            "blob toan 0 dai {len} byte phai tra Err(Error::Crypto)"
        );
    }
}

#[test]
fn appending_or_removing_a_byte_is_rejected() {
    let key = aead::generate_note_key().expect("generate_note_key");
    let blob = aead::encrypt(&key, b"du lieu kiem thu", b"note-len").expect("encrypt");

    let mut extended = blob.clone();
    extended.push(0x00);
    assert!(
        matches!(aead::decrypt(&key, &extended, b"note-len"), Err(Error::Crypto(_))),
        "them 1 byte vao cuoi blob phai bi tu choi"
    );

    let truncated = &blob[..blob.len() - 1];
    assert!(
        matches!(aead::decrypt(&key, truncated, b"note-len"), Err(Error::Crypto(_))),
        "bo byte cuoi cua blob phai bi tu choi"
    );
}

#[test]
fn flipping_any_byte_of_nonce_ciphertext_or_tag_is_rejected() {
    let key = aead::generate_note_key().expect("generate_note_key");
    let msg = [0x5Au8; 20];
    let blob = aead::encrypt(&key, &msg, b"note-20").expect("encrypt");
    assert_eq!(blob.len(), aead::NONCE_LEN + msg.len() + aead::TAG_LEN);

    for idx in 0..blob.len() {
        let mut tampered = blob.clone();
        tampered[idx] ^= 0x01;
        assert!(
            matches!(aead::decrypt(&key, &tampered, b"note-20"), Err(Error::Crypto(_))),
            "lat bit tai vi tri {idx} phai bi tu choi"
        );
    }
}

#[test]
fn nonces_do_not_repeat_across_1000_encryptions() {
    let key = aead::generate_note_key().expect("generate_note_key");
    let mut nonces: HashSet<[u8; aead::NONCE_LEN]> = HashSet::with_capacity(1000);
    for _ in 0..1000 {
        let blob = aead::encrypt(&key, b"same-plaintext", b"same-aad").expect("encrypt");
        let nonce: [u8; aead::NONCE_LEN] = blob[..aead::NONCE_LEN].try_into().unwrap();
        assert!(nonces.insert(nonce), "phat hien nonce bi trung lap");
    }
    assert_eq!(nonces.len(), 1000);
}

#[test]
fn kdf_rejects_too_short_salt_without_panic() {
    // Theo tai lieu argon2 0.6.0, MIN_SALT_LEN = 8 byte; salt ngan hon 8 byte tra SaltTooShort.
    for short_salt in [&b""[..], &[0x11u8; 1], &[0x22u8; 7]] {
        assert!(
            matches!(
                kdf::derive_login_and_master("mat-khau-thu-nghiem", short_salt),
                Err(Error::Crypto(_))
            ),
            "salt dai {} byte phai bi tu choi",
            short_salt.len()
        );
    }
    // Bien hop le nho nhat (8 byte) phai duoc chap nhan.
    assert!(kdf::derive_login_and_master("mat-khau-thu-nghiem", &[0x33u8; 8]).is_ok());
}

#[test]
fn kdf_output_depends_on_password_and_salt() {
    let salt = [0x42u8; 16];
    let (login_base, master_base) =
        kdf::derive_login_and_master("mat-khau-co-dinh-A", &salt).expect("derive base");
    assert_ne!(login_base, master_base);

    let (login_pw, master_pw) =
        kdf::derive_login_and_master("mat-khau-co-dinh-B", &salt).expect("derive diff pw");
    assert_ne!(login_base, login_pw);
    assert_ne!(master_base, master_pw);
    assert_ne!(login_pw, master_pw);

    let mut salt_diff = salt;
    salt_diff[15] ^= 0x01;
    let (login_salt, master_salt) =
        kdf::derive_login_and_master("mat-khau-co-dinh-A", &salt_diff).expect("derive diff salt");
    assert_ne!(login_base, login_salt);
    assert_ne!(master_base, master_salt);
    assert_ne!(login_salt, master_salt);
}

#[test]
fn kdf_golden_value_guards_parameters() {
    // Phep bao ve hoi quy tham so (m=19456 KiB, t=2, p=1, out=32B, HKDF-SHA256 info labels):
    // gia tri vang lay tu lan chay hien tai cua ma nguon de ngan thay doi vo tinh lam nguoi dung
    // cu khong dang nhap duoc; DAY KHONG PHAI kiem chung doc lap.
    let salt = *b"0123456789abcdef";
    let (login, master) =
        kdf::derive_login_and_master("securenotes-golden-pass-v1", &salt).expect("derive golden");

    assert_eq!(
        to_hex(&login),
        "0306492c4af545542bb1b6912d821a468fc68beb7fb18ac50eb2508c75a2fea0"
    );
    assert_eq!(
        to_hex(&master),
        "16fd31386fd54be9dab649b86a675ec61001aa53ca8ac618fdbf452040713ab5"
    );
}

#[test]
fn keywrap_size_and_no_plaintext_key() {
    let wrapping_key = aead::generate_note_key().expect("wrapping_key");
    let note_key = aead::generate_note_key().expect("note_key");
    let wrapped = keywrap::wrap_key(&wrapping_key, &note_key, "note-wrap-size").expect("wrap_key");

    assert_eq!(wrapped.len(), aead::NONCE_LEN + 32 + aead::TAG_LEN);
    assert_eq!(wrapped.len(), 60);
    assert!(
        !wrapped.windows(32).any(|w| w == note_key),
        "khoa ghi chu ban ro khong duoc xuat hien trong ban boc"
    );
}

#[test]
fn keywrap_rejects_wrong_id_wrong_key_and_tampering() {
    let wrapping_key = aead::generate_note_key().expect("wrapping_key");
    let wrong_wrapping_key = aead::generate_note_key().expect("wrong_wrapping_key");
    let note_key = aead::generate_note_key().expect("note_key");
    let wrapped = keywrap::wrap_key(&wrapping_key, &note_key, "note-orig").expect("wrap_key");

    assert!(matches!(
        keywrap::unwrap_key(&wrong_wrapping_key, &wrapped, "note-orig"),
        Err(Error::Crypto(_))
    ));
    assert!(matches!(
        keywrap::unwrap_key(&wrapping_key, &wrapped, "note-other"),
        Err(Error::Crypto(_))
    ));

    for idx in 0..wrapped.len() {
        let mut tampered = wrapped.clone();
        tampered[idx] ^= 0x01;
        assert!(
            matches!(
                keywrap::unwrap_key(&wrapping_key, &tampered, "note-orig"),
                Err(Error::Crypto(_))
            ),
            "sua 1 byte tai vi tri {idx} cua ban boc phai bi tu choi"
        );
    }
}

#[test]
fn errors_do_not_leak_secrets() {
    let key = [0xABu8; 32];
    let wrong_key = [0xCDu8; 32];
    let password = "MatKhauBiMatKhongDuocLo-987654";
    let plaintext = "BanRoBiMatKhongDuocLo-123456";

    let blob = aead::encrypt(&key, plaintext.as_bytes(), b"note-leak").expect("encrypt");
    let wrapped = keywrap::wrap_key(&key, &wrong_key, "note-leak").expect("wrap");

    let errors = [
        aead::decrypt(&wrong_key, &blob, b"note-leak").unwrap_err(),
        aead::decrypt(&key, &[0u8; 5], b"note-leak").unwrap_err(),
        kdf::derive_login_and_master(password, &[0u8; 3]).unwrap_err(),
        keywrap::unwrap_key(&key, &wrapped, "note-wrong-id").unwrap_err(),
    ];

    let key_hex = to_hex(&key);
    let wrong_key_hex = to_hex(&wrong_key);
    let key_debug = format!("{key:?}");
    let wrong_key_debug = format!("{wrong_key:?}");

    for err in &errors {
        let display = format!("{err}");
        let debug = format!("{err:?}");
        for text in [&display, &debug] {
            assert!(!text.contains(password), "loi lam lo mat khau: {text}");
            assert!(!text.contains(&key_hex), "loi lam lo hex cua key: {text}");
            assert!(!text.contains(&wrong_key_hex), "loi lam lo hex cua wrong_key: {text}");
            assert!(!text.contains(&key_debug), "loi lam lo Debug cua key: {text}");
            assert!(!text.contains(&wrong_key_debug), "loi lam lo Debug cua wrong_key: {text}");
            assert!(!text.contains(plaintext), "loi lam lo ban ro: {text}");
        }
    }
}

fn from_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "chuoi hex phai co do dai chan");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("ky tu hex hop le"))
        .collect()
}

#[test]
fn aead_decrypt_opens_blob_from_independent_implementation() {
    // Vector KAT do cai dat doc lap (Python cryptography / OpenSSL AES-GCM) tao ra.
    let key: [u8; 32] = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        .try_into()
        .expect("key 32 byte");
    let blob = from_hex(
        "a0a1a2a3a4a5a6a7a8a9aaabbe71120d26a363d04e45e3b27e5aacbf50ce387e\
         b2c52d4cf76743eb5fdf1d74f23d06ab81bdcb2ce8c72f0fd98148f1d1870ef733",
    );
    assert_eq!(blob.len(), 65);

    let plaintext = aead::decrypt(&key, &blob, b"note-kat-1").expect("giai ma KAT");
    assert_eq!(plaintext, b"Xin chao, day la ban ro kiem thu KAT.");
    assert!(matches!(
        aead::decrypt(&key, &blob, b"note-kat-2"),
        Err(Error::Crypto(_))
    ));
}

#[test]
fn keywrap_unwrap_opens_key_from_independent_implementation() {
    // Vector KAT do cai dat doc lap (Python cryptography / OpenSSL AES-GCM) tao ra.
    let wrapping_key: [u8; 32] =
        from_hex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
            .try_into()
            .expect("wrapping_key 32 byte");
    let wrapped = from_hex(
        "b0b1b2b3b4b5b6b7b8b9babb76bb6804d6668e497a4457b14f70d379c662f0c8\
         de1dc266b81df503897a5380a96eb8867d10db65a582949400d47d97",
    );
    assert_eq!(wrapped.len(), 60);

    let expected_note_key: [u8; 32] =
        from_hex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
            .try_into()
            .expect("note_key 32 byte");
    let unwrapped =
        keywrap::unwrap_key(&wrapping_key, &wrapped, "note-kat-wrap").expect("go boc KAT");
    assert_eq!(unwrapped, expected_note_key);
    assert!(matches!(
        keywrap::unwrap_key(&wrapping_key, &wrapped, "note-kat-other"),
        Err(Error::Crypto(_))
    ));
}
