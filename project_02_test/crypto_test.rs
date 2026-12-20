//! NV1: kiem thu ma hoa/giai ma va bao ve khoa (de 2.1: "Ma hoa/giai ma").
#[macro_use]
mod test_util;

use std::collections::HashSet;

use aes_gcm::{
    aead::{array::Array, Aead, KeyInit, Payload},
    Aes256Gcm,
};
use securenotes::crypto::{aead, kdf, keywrap};
use securenotes::Error;

#[test]
fn aead_round_trip() {
    let key = need!(aead::generate_note_key(), "generate_note_key");
    for msg in [
        &b""[..],
        b"x",
        b"ghi chu tieng Viet co dau",
        &[0u8; 100_000],
    ] {
        let blob = need!(aead::encrypt(&key, msg, b"note-1"), "encrypt");
        assert_eq!(aead::decrypt(&key, &blob, b"note-1").unwrap(), msg);
    }
}

#[test]
fn ciphertext_hides_plaintext_and_has_overhead() {
    let key = need!(aead::generate_note_key(), "generate_note_key");
    let msg = b"noi dung bi mat noi dung bi mat";
    let blob = need!(aead::encrypt(&key, msg, b"n"), "encrypt");
    assert_eq!(blob.len(), 1 + aead::NONCE_LEN + msg.len() + aead::TAG_LEN);
    assert_eq!(blob[0], aead::BLOB_VERSION);
    assert!(
        !blob.windows(msg.len()).any(|w| w == msg),
        "ban ro lo trong blob"
    );
}

#[test]
fn nonce_is_fresh_each_time() {
    let key = need!(aead::generate_note_key(), "generate_note_key");
    let a = need!(aead::encrypt(&key, b"same", b"n"), "encrypt");
    let b = need!(aead::encrypt(&key, b"same", b"n"), "encrypt");
    assert_ne!(a, b, "cung khoa, cung ban ro phai ra blob khac nhau");
    assert_ne!(
        a[1..1 + aead::NONCE_LEN],
        b[1..1 + aead::NONCE_LEN],
        "nonce bi dung lai"
    );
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
        assert!(
            matches!(aead::decrypt(&key, &bad, b"n"), Err(Error::Crypto(_))),
            "byte {i} sua ma van giai ma duoc"
        );
    }
    // Cat ngan.
    assert!(aead::decrypt(&key, &blob[..blob.len() - 1], b"n").is_err());
    assert!(
        aead::decrypt(&key, &blob[..5], b"n").is_err(),
        "blob ngan hon nonce khong duoc panic"
    );
    assert!(aead::decrypt(&key, &[], b"n").is_err());
}

#[test]
fn wrong_key_or_wrong_aad_fails() {
    let k1 = need!(aead::generate_note_key(), "generate_note_key");
    let k2 = need!(aead::generate_note_key(), "generate_note_key");
    let blob = need!(aead::encrypt(&k1, b"secret", b"note-1"), "encrypt");
    assert!(aead::decrypt(&k2, &blob, b"note-1").is_err(), "sai khoa");
    assert!(
        aead::decrypt(&k1, &blob, b"note-2").is_err(),
        "sai AAD: blob khong duoc doi sang ghi chu khac"
    );
}

#[test]
fn kdf_is_deterministic_and_separates_login_from_master() {
    let salt = need!(kdf::generate_salt(), "generate_salt");
    let (login1, master1) = need!(kdf::derive_login_and_master("mat-khau-1", &salt), "derive");
    let (login2, master2) = kdf::derive_login_and_master("mat-khau-1", &salt).unwrap();
    assert_eq!(
        (login1, master1),
        (login2, master2),
        "cung dau vao phai ra cung ket qua"
    );
    assert_ne!(
        login1, master1,
        "login_secret va master_key phai doc lap, neu khong server tinh ra master_key"
    );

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
    assert_eq!(
        keywrap::unwrap_key(&master, &wrapped, "note-1").unwrap(),
        note_key
    );

    let other = aead::generate_note_key().unwrap();
    assert!(
        keywrap::unwrap_key(&other, &wrapped, "note-1").is_err(),
        "sai khoa boc"
    );
    assert!(
        keywrap::unwrap_key(&master, &wrapped, "note-2").is_err(),
        "sai note_id"
    );
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn empty_plaintext_round_trip() {
    let key = aead::generate_note_key().expect("generate_note_key");
    let blob = aead::encrypt(&key, b"", b"empty-note").expect("encrypt empty");
    assert_eq!(blob.len(), 1 + aead::NONCE_LEN + aead::TAG_LEN);
    assert_eq!(blob[0], aead::BLOB_VERSION);
    let plain = aead::decrypt(&key, &blob, b"empty-note").expect("decrypt empty");
    assert!(plain.is_empty());
}

#[test]
fn multi_megabyte_file_round_trip() {
    let key = aead::generate_note_key().expect("generate_note_key");
    let data: Vec<u8> = (0..(4 * 1024 * 1024)).map(|i| (i % 256) as u8).collect();
    let blob = aead::encrypt(&key, &data, b"large-note").expect("encrypt 4 MiB");
    assert_eq!(blob.len(), 1 + aead::NONCE_LEN + data.len() + aead::TAG_LEN);
    let plain = aead::decrypt(&key, &blob, b"large-note").expect("decrypt 4 MiB");
    assert_eq!(plain, data);
}

#[test]
fn short_or_truncated_blobs_are_rejected_without_panic() {
    let key = aead::generate_note_key().expect("generate_note_key");
    for len in [0usize, 1, 11, 12, 13, 28, 29] {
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
        matches!(
            aead::decrypt(&key, &extended, b"note-len"),
            Err(Error::Crypto(_))
        ),
        "them 1 byte vao cuoi blob phai bi tu choi"
    );

    let truncated = &blob[..blob.len() - 1];
    assert!(
        matches!(
            aead::decrypt(&key, truncated, b"note-len"),
            Err(Error::Crypto(_))
        ),
        "bo byte cuoi cua blob phai bi tu choi"
    );
}

#[test]
fn flipping_any_byte_of_nonce_ciphertext_or_tag_is_rejected() {
    let key = aead::generate_note_key().expect("generate_note_key");
    let msg = [0x5Au8; 20];
    let blob = aead::encrypt(&key, &msg, b"note-20").expect("encrypt");
    assert_eq!(blob.len(), 1 + aead::NONCE_LEN + msg.len() + aead::TAG_LEN);

    for idx in 0..blob.len() {
        let mut tampered = blob.clone();
        tampered[idx] ^= 0x01;
        assert!(
            matches!(
                aead::decrypt(&key, &tampered, b"note-20"),
                Err(Error::Crypto(_))
            ),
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
        let nonce: [u8; aead::NONCE_LEN] = blob[1..1 + aead::NONCE_LEN].try_into().unwrap();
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
    // Gia tri vang bo C (Argon2id v0x13 m=65536 KiB, t=3, p=4, out=32B -> HKDF-SHA256 salt=None)
    // do Chi huy tinh doc lap; bao ve hoi quy tham so KDF.
    let salt: [u8; 16] = core::array::from_fn(|i| i as u8);
    let (login, master) =
        kdf::derive_login_and_master("correct horse battery staple", &salt).expect("derive golden");

    assert_eq!(
        to_hex(&login),
        "8bfc6170a999ed7e9b73475151b1fb3c9c644e67704686a8acd63535e45b31e6"
    );
    assert_eq!(
        to_hex(&master),
        "3e9dab053775596820625cb4b9863c7eac6494be06d59719cfa2c2cb0debc0f2"
    );
}

#[test]
fn keywrap_size_and_no_plaintext_key() {
    let wrapping_key = aead::generate_note_key().expect("wrapping_key");
    let note_key = aead::generate_note_key().expect("note_key");
    let wrapped = keywrap::wrap_key(&wrapping_key, &note_key, "note-wrap-size").expect("wrap_key");

    assert_eq!(wrapped.len(), 1 + aead::NONCE_LEN + 32 + aead::TAG_LEN);
    assert_eq!(wrapped.len(), 61);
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
            assert!(
                !text.contains(&wrong_key_hex),
                "loi lam lo hex cua wrong_key: {text}"
            );
            assert!(
                !text.contains(&key_debug),
                "loi lam lo Debug cua key: {text}"
            );
            assert!(
                !text.contains(&wrong_key_debug),
                "loi lam lo Debug cua wrong_key: {text}"
            );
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
    // Vector KAT v1 (57 byte = 1B version 0x01 || 12B nonce || 28B ct || 16B tag)
    // do Chi huy tinh doc lap bang Python cryptography 50.0.2.
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let blob = from_hex(
        "01a0a1a2a3a4a5a6a7a8a9aaab957d1f5837ae6cd01600f4fe6015acba15c274\
         60fed62b02e86b5ef2d34fceac47119537f4107ccc95c30fc0",
    );
    assert_eq!(blob.len(), 57);

    let plaintext = aead::decrypt(&key, &blob, b"note-aad").expect("giai ma KAT v1");
    assert_eq!(plaintext, b"securenotes-golden-plaintext");
    assert!(matches!(
        aead::decrypt(&key, &blob, b"note-aad-other"),
        Err(Error::Crypto(_))
    ));
}

#[test]
fn keywrap_unwrap_opens_key_from_independent_implementation() {
    // Vector KAT v1 (61 byte = 1B version 0x01 || 12B nonce || 32B ct || 16B tag)
    // do Chi huy tinh doc lap bang Python cryptography 50.0.2.
    let wrapping_key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let wrapped = from_hex(
        "01b0b1b2b3b4b5b6b7b8b9babbd91418e8a888fd180fb1dde98110c68dd46d1b\
         81417bd9620697d8aa00dfac4924fb2650e7c980624b4cd0bd79b72260",
    );
    assert_eq!(wrapped.len(), 61);

    let expected_note_key: [u8; 32] = core::array::from_fn(|i| (0x40 + i) as u8);
    let unwrapped = keywrap::unwrap_key(&wrapping_key, &wrapped, "note-1").expect("go boc KAT v1");
    assert_eq!(unwrapped, expected_note_key);
    assert!(matches!(
        keywrap::unwrap_key(&wrapping_key, &wrapped, "note-2"),
        Err(Error::Crypto(_))
    ));
}

#[test]
fn blob_version_byte_mismatch_and_short_blobs_are_rejected() {
    let key = aead::generate_note_key().expect("generate_note_key");
    let blob = aead::encrypt(&key, b"du lieu phien ban 1", b"note-v1").expect("encrypt");
    assert_eq!(blob[0], aead::BLOB_VERSION);

    let mut flipped = blob.clone();
    flipped[0] ^= 0x01;
    assert!(matches!(
        aead::decrypt(&key, &flipped, b"note-v1"),
        Err(Error::Crypto(_))
    ));

    for bad_ver in [0x00u8, 0x02, 0xff] {
        let mut altered = blob.clone();
        altered[0] = bad_ver;
        assert!(matches!(
            aead::decrypt(&key, &altered, b"note-v1"),
            Err(Error::Crypto(_))
        ));
    }

    for len in [0usize, 1, 28] {
        let mut short = vec![0u8; len];
        if let Some(first) = short.first_mut() {
            *first = aead::BLOB_VERSION;
        }
        assert!(matches!(
            aead::decrypt(&key, &short, b"note-v1"),
            Err(Error::Crypto(_))
        ));
    }
}

#[test]
fn blob_without_version_byte_in_aad_is_rejected() {
    let key = aead::generate_note_key().expect("generate_note_key");
    let nonce_bytes = [0x42u8; aead::NONCE_LEN];
    let caller_aad = b"note-aad-missing-ver";
    let cipher = Aes256Gcm::new_from_slice(&key).expect("cipher");

    // Ma hoa truc tiep voi AAD CHI gom aad nguoi goi (KHONG gan BLOB_VERSION).
    let ct = cipher
        .encrypt(
            &Array(nonce_bytes),
            Payload {
                msg: b"ban ro",
                aad: caller_aad,
            },
        )
        .expect("raw encrypt");

    let mut forged = Vec::with_capacity(1 + aead::NONCE_LEN + ct.len());
    forged.push(aead::BLOB_VERSION);
    forged.extend_from_slice(&nonce_bytes);
    forged.extend_from_slice(&ct);

    assert!(
        matches!(
            aead::decrypt(&key, &forged, caller_aad),
            Err(Error::Crypto(_))
        ),
        "blob khong xac thuc byte phien ban trong AAD phai bi tu choi"
    );
}

#[test]
fn versioned_aead_round_trip_fresh_nonce_and_exact_length() {
    let key = aead::generate_note_key().expect("generate_note_key");
    let msg = b"kiem thu dinh dang v1 co byte phien ban";
    let aad = b"note-v1-rt";

    let blob1 = aead::encrypt(&key, msg, aad).expect("encrypt 1");
    let blob2 = aead::encrypt(&key, msg, aad).expect("encrypt 2");

    assert_eq!(blob1[0], aead::BLOB_VERSION);
    assert_eq!(blob2[0], aead::BLOB_VERSION);
    assert_eq!(blob1.len(), msg.len() + 29);
    assert_eq!(blob2.len(), msg.len() + 29);
    assert_ne!(blob1[1..1 + aead::NONCE_LEN], blob2[1..1 + aead::NONCE_LEN]);
    assert_eq!(aead::decrypt(&key, &blob1, aad).expect("decrypt 1"), msg);
    assert_eq!(aead::decrypt(&key, &blob2, aad).expect("decrypt 2"), msg);
}
