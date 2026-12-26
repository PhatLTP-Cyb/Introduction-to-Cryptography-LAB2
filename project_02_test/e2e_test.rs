//! NV4: kiem thu ma hoa dau-cuoi: trao doi khoa va khoa phien (de 2.1: "Ma hoa dau-cuoi").
#[macro_use]
mod test_util;

use securenotes::crypto::{aead, keywrap};
use securenotes::{e2e, Error};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

#[test]
fn both_sides_derive_the_same_session_key() {
    let (alice_sk, alice_pk) = need!(e2e::generate_keypair(), "generate_keypair");
    let (bob_sk, bob_pk) = e2e::generate_keypair().unwrap();
    let ctx = b"note-1|alice|bob";
    let k_alice = need!(
        e2e::derive_session_key(&alice_sk, &bob_pk, ctx),
        "derive_session_key"
    );
    let k_bob = e2e::derive_session_key(&bob_sk, &alice_pk, ctx).unwrap();
    assert_eq!(k_alice, k_bob);
    assert_ne!(k_alice, [0u8; 32]);
}

#[test]
fn session_key_is_not_the_raw_dh_output_and_depends_on_context() {
    let (a_sk, _) = need!(e2e::generate_keypair(), "generate_keypair");
    let (_, b_pk) = e2e::generate_keypair().unwrap();
    let k1 = need!(
        e2e::derive_session_key(&a_sk, &b_pk, b"note-1"),
        "derive_session_key"
    );
    let k2 = e2e::derive_session_key(&a_sk, &b_pk, b"note-2").unwrap();
    assert_ne!(
        k1, k2,
        "moi lan chia se phai co khoa phien rieng (HKDF info)"
    );
}

#[test]
fn keypairs_are_fresh_and_public_matches_secret_length() {
    let (sk1, pk1) = need!(e2e::generate_keypair(), "generate_keypair");
    let (sk2, pk2) = e2e::generate_keypair().unwrap();
    assert_ne!(sk1, sk2);
    assert_ne!(pk1, pk2);
    assert_ne!(sk1, pk1, "khoa cong khai khong duoc trung khoa bi mat");
}

#[test]
fn third_party_cannot_derive_the_key() {
    let (_, alice_pk) = need!(e2e::generate_keypair(), "generate_keypair");
    let (bob_sk, bob_pk) = e2e::generate_keypair().unwrap();
    let (eve_sk, _) = e2e::generate_keypair().unwrap();
    let ctx = b"ctx";
    let real = need!(
        e2e::derive_session_key(&bob_sk, &alice_pk, ctx),
        "derive_session_key"
    );
    // Eve chi co hai khoa cong khai va khoa bi mat cua chinh minh.
    let eve1 = e2e::derive_session_key(&eve_sk, &bob_pk, ctx).unwrap();
    let eve2 = e2e::derive_session_key(&eve_sk, &alice_pk, ctx).unwrap();
    assert_ne!(real, eve1);
    assert_ne!(real, eve2);
}

#[test]
fn low_order_public_key_is_rejected() {
    let (sk, _) = need!(e2e::generate_keypair(), "generate_keypair");
    // Diem bac thap: DH ra toan 0, ai cung tinh duoc.
    assert!(
        e2e::derive_session_key(&sk, &[0u8; 32], b"ctx").is_err(),
        "khoa cong khai toan 0 phai bi tu choi"
    );
}

#[test]
fn fingerprint_is_stable_and_distinguishes_keys() {
    let (_, pk1) = need!(e2e::generate_keypair(), "generate_keypair");
    let (_, pk2) = e2e::generate_keypair().unwrap();
    let f1 = need!(e2e::fingerprint(&pk1), "fingerprint");
    assert_eq!(f1, e2e::fingerprint(&pk1).unwrap());
    assert_ne!(f1, e2e::fingerprint(&pk2).unwrap());
}

/// Ca luong: Alice gui khoa ghi chu cho Bob qua server ma server khong doc duoc.
#[test]
fn end_to_end_note_key_transfer() {
    let (bob_sk, bob_pk) = need!(e2e::generate_keypair(), "generate_keypair");

    // Alice: khoa tam thoi + khoa phien + boc khoa ghi chu.
    let (mut eph_sk, eph_pk) = e2e::generate_keypair().unwrap();
    let ctx = b"note-1|alice|bob";
    let note_key = need!(aead::generate_note_key(), "generate_note_key");
    let session_a = need!(
        e2e::derive_session_key(&eph_sk, &bob_pk, ctx),
        "derive_session_key"
    );
    let envelope = need!(
        keywrap::wrap_key(&session_a, &note_key, "note-1"),
        "wrap_key"
    );
    eph_sk.zeroize(); // khoa tam thoi bi huy sau khi dung
    assert_eq!(eph_sk, [0u8; 32]);

    // Server chi thay (eph_pk, envelope). Bob go boc.
    let session_b = e2e::derive_session_key(&bob_sk, &eph_pk, ctx).unwrap();
    assert_eq!(
        keywrap::unwrap_key(&session_b, &envelope, "note-1").unwrap(),
        note_key
    );
}

fn from_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "chuoi hex phai co do dai chan");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex hop le"))
        .collect()
}

fn from_hex_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "chuoi hex khoa phai dai 64 ky tu");
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex hop le");
    }
    out
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

// Vector nguyen van tu RFC 7748 muc 6.1 (https://www.rfc-editor.org/rfc/rfc7748.txt, tr. 14).
const RFC7748_ALICE_SK_HEX: &str =
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const RFC7748_ALICE_PK_HEX: &str =
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const RFC7748_BOB_SK_HEX: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const RFC7748_BOB_PK_HEX: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const RFC7748_SHARED_K_HEX: &str =
    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

#[test]
fn rfc7748_section_6_1_test_vector_matches_x25519_dalek() {
    let alice_sk = StaticSecret::from(from_hex_32(RFC7748_ALICE_SK_HEX));
    let bob_sk = StaticSecret::from(from_hex_32(RFC7748_BOB_SK_HEX));
    let expected_alice_pk = from_hex_32(RFC7748_ALICE_PK_HEX);
    let expected_bob_pk = from_hex_32(RFC7748_BOB_PK_HEX);
    let expected_k = from_hex_32(RFC7748_SHARED_K_HEX);

    let alice_pk = X25519PublicKey::from(&alice_sk);
    let bob_pk = X25519PublicKey::from(&bob_sk);
    assert_eq!(alice_pk.to_bytes(), expected_alice_pk);
    assert_eq!(bob_pk.to_bytes(), expected_bob_pk);

    let shared_ab = alice_sk.diffie_hellman(&bob_pk);
    let shared_ba = bob_sk.diffie_hellman(&alice_pk);
    assert_eq!(shared_ab.as_bytes(), &expected_k);
    assert_eq!(shared_ba.as_bytes(), &expected_k);
    assert!(shared_ab.was_contributory());
}

fn low_order_public_keys() -> Vec<e2e::PublicKey> {
    // Danh sach 7 diem bac thap goc tren Curve25519 (little-endian 32 byte):
    // u = 0, 1, p-1, p, p+1 (voi p = 2^255 - 19) va 2 diem bac 8;
    // moi gia tri kem bien the bat bit 255 (byte cuoi |= 0x80) -> tong 14 diem.
    let zero = [0u8; 32];
    let mut one = [0u8; 32];
    one[0] = 1;

    let mut p_minus_1 = [0xffu8; 32];
    p_minus_1[0] = 0xec;
    p_minus_1[31] = 0x7f;

    let mut p_val = p_minus_1;
    p_val[0] = 0xed;

    let mut p_plus_1 = p_minus_1;
    p_plus_1[0] = 0xee;

    let order_8_a = from_hex_32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
    let order_8_b = from_hex_32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157");

    let base_points = [zero, one, p_minus_1, p_val, p_plus_1, order_8_a, order_8_b];
    let mut all = Vec::with_capacity(base_points.len() * 2);
    for pt in base_points {
        all.push(pt);
        let mut with_high_bit = pt;
        with_high_bit[31] |= 0x80;
        all.push(with_high_bit);
    }
    all
}

#[test]
fn low_order_points_all_zero_and_order_8_are_rejected() {
    let (sk, _) = e2e::generate_keypair().unwrap();
    let ctx = e2e::make_context("note-low", "alice", "bob");

    let low_order = low_order_public_keys();
    assert_eq!(low_order.len(), 14);
    for bad_pk in low_order {
        let err = e2e::derive_session_key(&sk, &bad_pk, &ctx).unwrap_err();
        assert!(matches!(err, Error::Crypto(_)));
    }
}

#[test]
fn derive_session_key_is_symmetric_for_both_parties() {
    let (alice_sk, alice_pk) = e2e::generate_keypair().unwrap();
    let (bob_sk, bob_pk) = e2e::generate_keypair().unwrap();
    let ctx = e2e::make_context("note-sym-1", "alice", "bob");

    let k_alice = e2e::derive_session_key(&alice_sk, &bob_pk, &ctx).unwrap();
    let k_bob = e2e::derive_session_key(&bob_sk, &alice_pk, &ctx).unwrap();
    assert_eq!(k_alice, k_bob);
    assert_ne!(k_alice, [0u8; 32]);
}

#[test]
fn context_changes_session_key_and_make_context_prevents_ambiguity() {
    let (alice_sk, _) = e2e::generate_keypair().unwrap();
    let (_, bob_pk) = e2e::generate_keypair().unwrap();

    // Khong nhap nhang ranh gioi chuoi: ("ab","c") khac ("a","bc").
    let c1 = e2e::make_context("ab", "c", "recipient");
    let c2 = e2e::make_context("a", "bc", "recipient");
    assert_ne!(c1, c2);

    let c3 = e2e::make_context("note-1", "ab", "c");
    let c4 = e2e::make_context("note-1", "a", "bc");
    assert_ne!(c3, c4);

    // Dao sender va recipient cho context khac nhau va khoa phien khac nhau.
    let c_ab = e2e::make_context("note-1", "alice", "bob");
    let c_ba = e2e::make_context("note-1", "bob", "alice");
    assert_ne!(c_ab, c_ba);

    let k_c1 = e2e::derive_session_key(&alice_sk, &bob_pk, &c1).unwrap();
    let k_c2 = e2e::derive_session_key(&alice_sk, &bob_pk, &c2).unwrap();
    let k_ab = e2e::derive_session_key(&alice_sk, &bob_pk, &c_ab).unwrap();
    let k_ba = e2e::derive_session_key(&alice_sk, &bob_pk, &c_ba).unwrap();
    assert_ne!(k_c1, k_c2);
    assert_ne!(k_ab, k_ba);
}

#[test]
fn different_keypairs_produce_different_session_keys() {
    let (alice_sk, _) = e2e::generate_keypair().unwrap();
    let (_, bob_pk) = e2e::generate_keypair().unwrap();
    let (_, carol_pk) = e2e::generate_keypair().unwrap();
    let (dave_sk, _) = e2e::generate_keypair().unwrap();
    let ctx = e2e::make_context("note-same-ctx", "alice", "bob");

    let k_ab = e2e::derive_session_key(&alice_sk, &bob_pk, &ctx).unwrap();
    let k_ac = e2e::derive_session_key(&alice_sk, &carol_pk, &ctx).unwrap();
    let k_db = e2e::derive_session_key(&dave_sk, &bob_pk, &ctx).unwrap();
    assert_ne!(k_ab, k_ac);
    assert_ne!(k_ab, k_db);
    assert_ne!(k_ac, k_db);
}

#[test]
fn derive_session_key_matches_independent_python_cryptography_golden_vector() {
    // Gia tri vang tinh doc lap bang Python 3.12 + cryptography 48.0.0
    // (X25519PrivateKey + HKDF-SHA256 salt=None, info = label || min(pk) || max(pk) || len(ctx)_be4 || ctx).
    let alice_sk = from_hex_32(RFC7748_ALICE_SK_HEX);
    let alice_pk = from_hex_32(RFC7748_ALICE_PK_HEX);
    let bob_sk = from_hex_32(RFC7748_BOB_SK_HEX);
    let bob_pk = from_hex_32(RFC7748_BOB_PK_HEX);
    let ctx = e2e::make_context("note-kat-e2e", "alice", "bob");

    let expected_session =
        from_hex_32("d7aac6c196efbce1294fe8a65513c3c98da2699c0ab68801f927f8dddd63027d");

    let k_alice = e2e::derive_session_key(&alice_sk, &bob_pk, &ctx).unwrap();
    let k_bob = e2e::derive_session_key(&bob_sk, &alice_pk, &ctx).unwrap();
    assert_eq!(k_alice, expected_session);
    assert_eq!(k_bob, expected_session);
}

#[test]
fn error_messages_do_not_leak_secret_or_key_material() {
    let secret = from_hex_32(RFC7748_ALICE_SK_HEX);
    let low_order = from_hex_32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
    let ctx = e2e::make_context("note-secret-leak", "alice", "bob");

    let err = e2e::derive_session_key(&secret, &low_order, &ctx).unwrap_err();
    let display = format!("{err}");
    let debug = format!("{err:?}");
    let secret_hex = to_hex(&secret);
    let secret_dbg = format!("{secret:?}");

    for rendered in [&display, &debug] {
        assert!(!rendered.contains(&secret_hex));
        assert!(!rendered.contains(&secret_dbg));
        assert!(!rendered.contains("e0eb7a7c"));
    }
}

#[test]
fn wrap_and_unwrap_identity_secret_round_trip_and_fresh_nonce() {
    let master_key = aead::generate_note_key().unwrap();
    let (identity_secret, _) = e2e::generate_keypair().unwrap();

    let wrapped_first = e2e::wrap_identity_secret(&master_key, &identity_secret, "alice").unwrap();
    let wrapped_second = e2e::wrap_identity_secret(&master_key, &identity_secret, "alice").unwrap();

    assert_eq!(wrapped_first.len(), 61);
    assert_eq!(wrapped_second.len(), 61);
    assert_ne!(
        wrapped_first, wrapped_second,
        "hai lan boc cung dau vao phai dung nonce ngau nhien khac nhau"
    );

    let unwrapped_first =
        e2e::unwrap_identity_secret(&master_key, &wrapped_first, "alice").unwrap();
    let unwrapped_second =
        e2e::unwrap_identity_secret(&master_key, &wrapped_second, "alice").unwrap();
    assert_eq!(unwrapped_first, identity_secret);
    assert_eq!(unwrapped_second, identity_secret);
}

#[test]
fn unwrap_identity_secret_rejects_wrong_username_wrong_key_and_tampering() {
    let master_key = aead::generate_note_key().unwrap();
    let other_master_key = aead::generate_note_key().unwrap();
    let (identity_secret, _) = e2e::generate_keypair().unwrap();

    let wrapped = e2e::wrap_identity_secret(&master_key, &identity_secret, "alice").unwrap();

    let wrong_user_err = e2e::unwrap_identity_secret(&master_key, &wrapped, "bob").unwrap_err();
    assert!(matches!(wrong_user_err, Error::Crypto(_)));

    let wrong_key_err =
        e2e::unwrap_identity_secret(&other_master_key, &wrapped, "alice").unwrap_err();
    assert!(matches!(wrong_key_err, Error::Crypto(_)));

    for idx in 0..wrapped.len() {
        let mut tampered = wrapped.clone();
        tampered[idx] ^= 0x01;
        let err = e2e::unwrap_identity_secret(&master_key, &tampered, "alice").unwrap_err();
        assert!(
            matches!(err, Error::Crypto(_)),
            "sua byte tai vi tri {idx} phai bi tu choi"
        );
    }
}

#[test]
fn derive_session_key_auth_matches_independent_golden_vector() {
    // Vector tham chieu do Chi huy tinh doc lap bang Python cryptography 50.0.2 + HKDF viet tay.
    let eph_secret = from_hex_32(RFC7748_ALICE_SK_HEX);
    let recipient_secret = from_hex_32(RFC7748_BOB_SK_HEX);
    let sender_static_secret: [u8; 32] = core::array::from_fn(|i| (0x20 + i) as u8);

    let eph_pub = from_hex_32(RFC7748_ALICE_PK_HEX);
    let sender_static_pub =
        from_hex_32("358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254");
    let recipient_pub = from_hex_32(RFC7748_BOB_PK_HEX);

    // Xac nhan khoa cong khai A khop khoa tinh sender_static_secret.
    assert_eq!(
        X25519PublicKey::from(&StaticSecret::from(sender_static_secret)).to_bytes(),
        sender_static_pub
    );

    let ctx = e2e::make_context("note-kat-e2e", "alice", "bob");
    assert_eq!(
        to_hex(&ctx),
        "0000000c6e6f74652d6b61742d65326500000005616c69636500000003626f62"
    );

    let expected = from_hex_32("f71fc442a6087b5f9611006d4d3589ace1e704d8a0a92c8b7fd397b78e32220c");

    let k_send =
        e2e::derive_session_key_auth_send(&eph_secret, &sender_static_secret, &recipient_pub, &ctx)
            .unwrap();
    let k_recv =
        e2e::derive_session_key_auth_recv(&recipient_secret, &eph_pub, &sender_static_pub, &ctx)
            .unwrap();
    assert_eq!(k_send, expected);
    assert_eq!(k_recv, expected);
}

#[test]
fn derive_session_key_auth_is_symmetric_for_random_keypairs() {
    let (eph_sk, eph_pk) = e2e::generate_keypair().unwrap();
    let (sender_sk, sender_pk) = e2e::generate_keypair().unwrap();
    let (recipient_sk, recipient_pk) = e2e::generate_keypair().unwrap();
    let ctx = e2e::make_context("note-auth-sym", "alice", "bob");

    let k_send =
        e2e::derive_session_key_auth_send(&eph_sk, &sender_sk, &recipient_pk, &ctx).unwrap();
    let k_recv =
        e2e::derive_session_key_auth_recv(&recipient_sk, &eph_pk, &sender_pk, &ctx).unwrap();
    assert_eq!(k_send, k_recv);
    assert_ne!(k_send, [0u8; 32]);
}

#[test]
fn derive_session_key_auth_changes_when_any_key_or_context_changes() {
    let (eph_sk, eph_pk) = e2e::generate_keypair().unwrap();
    let (eph_sk_2, eph_pk_2) = e2e::generate_keypair().unwrap();
    let (sender_sk, sender_pk) = e2e::generate_keypair().unwrap();
    let (sender_sk_2, sender_pk_2) = e2e::generate_keypair().unwrap();
    let (recipient_sk, recipient_pk) = e2e::generate_keypair().unwrap();
    let (_, recipient_pk_2) = e2e::generate_keypair().unwrap();

    let ctx = e2e::make_context("note-auth-1", "alice", "bob");
    let ctx_2 = e2e::make_context("note-auth-2", "alice", "bob");

    let k_base =
        e2e::derive_session_key_auth_send(&eph_sk, &sender_sk, &recipient_pk, &ctx).unwrap();

    let k_diff_e =
        e2e::derive_session_key_auth_send(&eph_sk_2, &sender_sk, &recipient_pk, &ctx).unwrap();
    let k_diff_a =
        e2e::derive_session_key_auth_send(&eph_sk, &sender_sk_2, &recipient_pk, &ctx).unwrap();
    let k_diff_b =
        e2e::derive_session_key_auth_send(&eph_sk, &sender_sk, &recipient_pk_2, &ctx).unwrap();
    let k_diff_ctx =
        e2e::derive_session_key_auth_send(&eph_sk, &sender_sk, &recipient_pk, &ctx_2).unwrap();

    assert_ne!(k_base, k_diff_e);
    assert_ne!(k_base, k_diff_a);
    assert_ne!(k_base, k_diff_b);
    assert_ne!(k_base, k_diff_ctx);

    // Kiem chieu nhan khi doi rieng E hoac A.
    let k_recv_diff_e =
        e2e::derive_session_key_auth_recv(&recipient_sk, &eph_pk_2, &sender_pk, &ctx).unwrap();
    let k_recv_diff_a =
        e2e::derive_session_key_auth_recv(&recipient_sk, &eph_pk, &sender_pk_2, &ctx).unwrap();
    assert_ne!(k_base, k_recv_diff_e);
    assert_ne!(k_base, k_recv_diff_a);
}

#[test]
fn derive_session_key_auth_differs_from_unauthenticated_session_key() {
    let (eph_sk, _) = e2e::generate_keypair().unwrap();
    let (sender_sk, _) = e2e::generate_keypair().unwrap();
    let (_, recipient_pk) = e2e::generate_keypair().unwrap();
    let ctx = e2e::make_context("note-domain-sep", "alice", "bob");

    let k_unauth = e2e::derive_session_key(&eph_sk, &recipient_pk, &ctx).unwrap();
    let k_auth =
        e2e::derive_session_key_auth_send(&eph_sk, &sender_sk, &recipient_pk, &ctx).unwrap();
    let k_auth_same_secret =
        e2e::derive_session_key_auth_send(&eph_sk, &eph_sk, &recipient_pk, &ctx).unwrap();

    assert_ne!(k_auth, k_unauth);
    assert_ne!(k_auth_same_secret, k_unauth);
}

#[test]
fn derive_session_key_auth_rejects_low_order_points_in_every_position() {
    let (eph_sk, eph_pk) = e2e::generate_keypair().unwrap();
    let (sender_sk, sender_pk) = e2e::generate_keypair().unwrap();
    let (recipient_sk, _) = e2e::generate_keypair().unwrap();
    let ctx = e2e::make_context("note-auth-low", "alice", "bob");

    let low_order = low_order_public_keys();
    assert_eq!(low_order.len(), 14);

    for bad_pk in low_order {
        let err_send_b =
            e2e::derive_session_key_auth_send(&eph_sk, &sender_sk, &bad_pk, &ctx).unwrap_err();
        assert!(matches!(err_send_b, Error::Crypto(_)));

        let err_recv_e =
            e2e::derive_session_key_auth_recv(&recipient_sk, &bad_pk, &sender_pk, &ctx)
                .unwrap_err();
        assert!(matches!(err_recv_e, Error::Crypto(_)));

        let err_recv_a =
            e2e::derive_session_key_auth_recv(&recipient_sk, &eph_pk, &bad_pk, &ctx).unwrap_err();
        assert!(matches!(err_recv_a, Error::Crypto(_)));
    }
}

#[test]
fn identity_secret_wrap_and_unwrap_reject_empty_username() {
    let master_key = aead::generate_note_key().unwrap();
    let (identity_secret, _) = e2e::generate_keypair().unwrap();
    let wrapped = e2e::wrap_identity_secret(&master_key, &identity_secret, "alice").unwrap();

    let wrap_err = e2e::wrap_identity_secret(&master_key, &identity_secret, "").unwrap_err();
    assert!(matches!(wrap_err, Error::Invalid(_)));

    let unwrap_err = e2e::unwrap_identity_secret(&master_key, &wrapped, "").unwrap_err();
    assert!(matches!(unwrap_err, Error::Invalid(_)));
}

#[test]
fn identity_secret_wrapping_is_domain_separated_from_note_key_wrapping() {
    let master_key = aead::generate_note_key().unwrap();
    let secret = aead::generate_note_key().unwrap();

    let wrapped_as_note = keywrap::wrap_key(&master_key, &secret, "note-1").unwrap();
    let cross_open_as_identity =
        e2e::unwrap_identity_secret(&master_key, &wrapped_as_note, "note-1").unwrap_err();
    assert!(matches!(cross_open_as_identity, Error::Crypto(_)));

    let wrapped_as_identity = e2e::wrap_identity_secret(&master_key, &secret, "note-1").unwrap();
    let cross_open_as_note =
        keywrap::unwrap_key(&master_key, &wrapped_as_identity, "note-1").unwrap_err();
    assert!(matches!(cross_open_as_note, Error::Crypto(_)));
}

#[test]
fn unwrap_identity_secret_matches_independent_python_cryptography_vector() {
    // Vector tinh doc lap bang Python cryptography 50.0.2 (AES-256-GCM,
    // nonce = 0xb0..0xbb, AAD = 0x01 || "keywrap:e2e-identity:alice").
    let master_key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let expected_secret: [u8; 32] = std::array::from_fn(|i| 0x60 + i as u8);
    let blob = from_hex(
        "01b0b1b2b3b4b5b6b7b8b9babbf93438c888a8dd382f91fdc9a130e6adf44d3b\
         a1615bf94226b7f88a20ff8c69672b4a2d3fb85f7543e6b9de96523af6",
    );
    assert_eq!(blob.len(), 61);

    let unwrapped = e2e::unwrap_identity_secret(&master_key, &blob, "alice").unwrap();
    assert_eq!(unwrapped, expected_secret);
}

#[test]
fn envelope_keywrap_matches_independent_python_cryptography_vector() {
    // Vector tinh doc lap bang Python cryptography 50.0.2 (AES-256-GCM,
    // nonce = 0xc0..0xcb, AAD = 0x01 || "keywrap:note-kat-e2e").
    let session_key =
        from_hex_32("f71fc442a6087b5f9611006d4d3589ace1e704d8a0a92c8b7fd397b78e32220c");
    let expected_note_key: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);
    let blob = from_hex(
        "01c0c1c2c3c4c5c6c7c8c9cacbdf67dc3c1c297c0614fb6ea821344193856880\
         7d8f208d019680b0416b92141fc4567374ba98fe1ac22a5be6a383bcbd",
    );
    assert_eq!(blob.len(), 61);

    let unwrapped = keywrap::unwrap_key(&session_key, &blob, "note-kat-e2e").unwrap();
    assert_eq!(unwrapped, expected_note_key);
}

#[test]
fn unwrap_identity_secret_errors_do_not_leak_key_material() {
    let master_key: [u8; 32] = std::array::from_fn(|i| 0x10 + i as u8);
    let wrong_master_key: [u8; 32] = std::array::from_fn(|i| 0x30 + i as u8);
    let identity_secret: [u8; 32] = std::array::from_fn(|i| 0x60 + i as u8);

    let wrapped = e2e::wrap_identity_secret(&master_key, &identity_secret, "alice").unwrap();
    let errors = [
        e2e::unwrap_identity_secret(&wrong_master_key, &wrapped, "alice").unwrap_err(),
        e2e::unwrap_identity_secret(&master_key, &wrapped, "bob").unwrap_err(),
        e2e::unwrap_identity_secret(&master_key, &wrapped, "").unwrap_err(),
        e2e::wrap_identity_secret(&master_key, &identity_secret, "").unwrap_err(),
    ];

    let master_hex = to_hex(&master_key);
    let wrong_master_hex = to_hex(&wrong_master_key);
    let secret_hex = to_hex(&identity_secret);

    for err in errors {
        let display = format!("{err}");
        let debug = format!("{err:?}");
        for rendered in [&display, &debug] {
            assert!(!rendered.contains(&master_hex));
            assert!(!rendered.contains(&wrong_master_hex));
            assert!(!rendered.contains(&secret_hex));
        }
    }
}

#[test]
fn derive_session_key_auth_errors_do_not_leak_key_material() {
    let eph_sk = from_hex_32(RFC7748_ALICE_SK_HEX);
    let eph_pk = from_hex_32(RFC7748_ALICE_PK_HEX);
    let sender_sk: [u8; 32] = core::array::from_fn(|i| (0x20 + i) as u8);
    let sender_pk = from_hex_32("358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254");
    let recipient_sk = from_hex_32(RFC7748_BOB_SK_HEX);
    let bad_pk = from_hex_32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157");
    let ctx = e2e::make_context("note-auth-leak", "alice", "bob");

    let errors = [
        e2e::derive_session_key_auth_send(&eph_sk, &sender_sk, &bad_pk, &ctx).unwrap_err(),
        e2e::derive_session_key_auth_recv(&recipient_sk, &bad_pk, &sender_pk, &ctx).unwrap_err(),
        e2e::derive_session_key_auth_recv(&recipient_sk, &eph_pk, &bad_pk, &ctx).unwrap_err(),
    ];

    let forbidden: Vec<String> = [eph_sk, sender_sk, recipient_sk, eph_pk, sender_pk, bad_pk]
        .iter()
        .flat_map(|k| [to_hex(k), format!("{k:?}")])
        .collect();

    for err in &errors {
        let display = format!("{err}");
        let debug = format!("{err:?}");
        for rendered in [&display, &debug] {
            for secret_repr in &forbidden {
                assert!(!rendered.contains(secret_repr));
            }
            assert!(!rendered.contains("5f9c95bc"));
        }
    }
}

mod server_tests {
    use std::collections::HashSet;
    use std::net::TcpListener;

    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use serde_json::{json, Value};
    use zeroize::Zeroize;

    use securenotes::crypto::{aead, kdf, keywrap};
    use securenotes::e2e;
    use securenotes::server::http;
    use securenotes::server::store::{Envelope, StoredNote};
    use securenotes::server::Service;

    const SALT_16: &[u8] = b"0123456789abcdef";

    fn service() -> Service {
        Service::new(
            b"pepper-cua-test-nv4".to_vec(),
            b"jwt-secret-cua-test-du-dai-32-byte!!".to_vec(),
        )
    }

    fn start_with(svc: Service) -> TestClient {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || http::serve_on(svc, listener));
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        TestClient {
            base: format!("http://{addr}"),
            agent,
        }
    }

    fn start() -> TestClient {
        start_with(service())
    }

    struct TestClient {
        base: String,
        agent: ureq::Agent,
    }

    struct AuthedClient<'a> {
        client: &'a TestClient,
        token: String,
    }

    fn read_response(mut resp: ureq::http::Response<ureq::Body>) -> (u16, String) {
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap();
        (status, body)
    }

    fn parse_json(body: &str) -> Value {
        serde_json::from_str(body).unwrap_or_else(|e| panic!("JSON loi ({e}): {body}"))
    }

    impl TestClient {
        fn get_anon(&self, path: &str) -> (u16, String) {
            let url = format!("{}{path}", self.base);
            read_response(self.agent.get(&url).call().unwrap())
        }

        fn post_anon(&self, path: &str, body: &Value) -> (u16, String) {
            let url = format!("{}{path}", self.base);
            let resp = self
                .agent
                .post(&url)
                .header("Content-Type", "application/json")
                .send(body.to_string())
                .unwrap();
            read_response(resp)
        }

        fn put_anon(&self, path: &str, body: &Value) -> (u16, String) {
            let url = format!("{}{path}", self.base);
            let resp = self
                .agent
                .put(&url)
                .header("Content-Type", "application/json")
                .send(body.to_string())
                .unwrap();
            read_response(resp)
        }

        fn register_user(&self, username: &str, login_secret: &[u8]) {
            let body = json!({
                "username": username,
                "kdf_salt": B64.encode(SALT_16),
                "login_secret": B64.encode(login_secret),
            });
            let (status, resp) = self.post_anon("/register", &body);
            assert_eq!(status, 201, "register {username} that bai: {resp}");
        }

        fn login_user(&self, username: &str, login_secret: &[u8]) -> AuthedClient<'_> {
            let body = json!({
                "username": username,
                "login_secret": B64.encode(login_secret),
            });
            let (status, resp) = self.post_anon("/login", &body);
            assert_eq!(status, 200, "login {username} that bai: {resp}");
            let token = parse_json(&resp)["token"].as_str().unwrap().to_string();
            AuthedClient {
                client: self,
                token,
            }
        }

        fn register_and_login(&self, username: &str) -> AuthedClient<'_> {
            let secret = format!("login-secret-{username}-0123456789");
            self.register_user(username, secret.as_bytes());
            self.login_user(username, secret.as_bytes())
        }
    }

    impl AuthedClient<'_> {
        fn get(&self, path: &str) -> (u16, String) {
            let url = format!("{}{path}", self.client.base);
            let resp = self
                .client
                .agent
                .get(&url)
                .header("Authorization", format!("Bearer {}", self.token))
                .call()
                .unwrap();
            read_response(resp)
        }

        fn post(&self, path: &str, body: &Value) -> (u16, String) {
            let url = format!("{}{path}", self.client.base);
            let resp = self
                .client
                .agent
                .post(&url)
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {}", self.token))
                .send(body.to_string())
                .unwrap();
            read_response(resp)
        }

        fn put(&self, path: &str, body: &Value) -> (u16, String) {
            let url = format!("{}{path}", self.client.base);
            let resp = self
                .client
                .agent
                .put(&url)
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {}", self.token))
                .send(body.to_string())
                .unwrap();
            read_response(resp)
        }

        fn upload_dummy_note(&self, note_id: &str) {
            let body = json!({
                "id": note_id,
                "name": format!("{note_id}.txt"),
                "blob": B64.encode([7u8; 45]),
                "wrapped_key": B64.encode([9u8; 61]),
            });
            let (status, resp) = self.post("/notes", &body);
            assert_eq!(status, 201, "upload {note_id} that bai: {resp}");
        }
    }

    fn valid_keys_body(pub_fill: u8, wrap_fill: u8) -> Value {
        json!({
            "public_key": B64.encode([pub_fill; 32]),
            "wrapped_secret_key": B64.encode([wrap_fill; 61]),
        })
    }

    fn valid_envelope_body(note_id: &str, recipient: &str) -> Value {
        json!({
            "note_id": note_id,
            "recipient": recipient,
            "ephemeral_public": B64.encode([0x22u8; 32]),
            "wrapped_key": B64.encode([0x33u8; 61]),
        })
    }

    #[test]
    fn keys_endpoints_require_a_token() {
        let client = start();

        assert_eq!(client.put_anon("/keys", &valid_keys_body(1, 2)).0, 401);
        assert_eq!(client.get_anon("/keys/alice").0, 401);
        assert_eq!(
            client
                .post_anon("/envelopes", &valid_envelope_body("note-1", "bob"))
                .0,
            401
        );
        assert_eq!(client.get_anon("/envelopes").0, 401);
    }

    #[test]
    fn put_keys_stores_pair_and_second_put_conflicts() {
        let client = start();
        let alice = client.register_and_login("alice");

        let pub1 = B64.encode([0x11u8; 32]);
        let wrap1 = B64.encode([0x22u8; 61]);
        let (st1, body1) = alice.put(
            "/keys",
            &json!({ "public_key": pub1, "wrapped_secret_key": wrap1 }),
        );
        assert_eq!(st1, 201, "{body1}");
        assert_eq!(parse_json(&body1), json!({}));

        let (st_get, body_get) = alice.get("/keys/alice");
        assert_eq!(st_get, 200, "{body_get}");
        let got = parse_json(&body_get);
        assert_eq!(got["username"], "alice");
        assert_eq!(got["public_key"], pub1);
        assert_eq!(got["wrapped_secret_key"], wrap1);

        let (st2, body2) = alice.put("/keys", &valid_keys_body(0xaa, 0xbb));
        assert_eq!(st2, 409, "{body2}");

        let (st_after, body_after) = alice.get("/keys/alice");
        assert_eq!(st_after, 200, "{body_after}");
        let after = parse_json(&body_after);
        assert_eq!(after["public_key"], pub1);
        assert_eq!(after["wrapped_secret_key"], wrap1);
    }

    #[test]
    fn put_keys_rejects_wrong_lengths_and_bad_base64() {
        let client = start();
        let alice = client.register_and_login("alice");

        let valid_pub = B64.encode([0x11u8; 32]);
        let valid_wrap = B64.encode([0x22u8; 61]);

        let bad_cases = [
            json!({ "public_key": B64.encode([1u8; 31]), "wrapped_secret_key": valid_wrap }),
            json!({ "public_key": B64.encode([1u8; 33]), "wrapped_secret_key": valid_wrap }),
            json!({ "public_key": valid_pub, "wrapped_secret_key": B64.encode([2u8; 60]) }),
            json!({ "public_key": valid_pub, "wrapped_secret_key": B64.encode([2u8; 62]) }),
            json!({ "public_key": "***khong-phai-b64***", "wrapped_secret_key": valid_wrap }),
            json!({ "public_key": valid_pub, "wrapped_secret_key": "***khong-phai-b64***" }),
        ];

        for payload in &bad_cases {
            let (status, body) = alice.put("/keys", payload);
            assert_eq!(status, 400, "phai tra 400 cho {payload}, nhan: {body}");
        }

        let (st_get, body_get) = alice.get("/keys/alice");
        assert_eq!(st_get, 404, "khong duoc ghi nua cap khoa: {body_get}");
    }

    #[test]
    fn get_keys_of_another_user_hides_the_wrapped_secret_key() {
        let client = start();
        let alice = client.register_and_login("alice");
        let bob = client.register_and_login("bob");

        let pub_alice = B64.encode([0x41u8; 32]);
        let wrap_alice = B64.encode([0x42u8; 61]);
        let (st, body) = alice.put(
            "/keys",
            &json!({ "public_key": pub_alice, "wrapped_secret_key": wrap_alice }),
        );
        assert_eq!(st, 201, "{body}");

        let (st_bob, body_bob) = bob.get("/keys/alice");
        assert_eq!(st_bob, 200, "{body_bob}");
        let view_bob = parse_json(&body_bob);
        assert_eq!(view_bob["username"], "alice");
        assert_eq!(view_bob["public_key"], pub_alice);
        assert!(
            view_bob.get("wrapped_secret_key").is_none(),
            "nguoi khac tuyet doi khong duoc thay wrapped_secret_key: {body_bob}"
        );

        let (st_self, body_self) = alice.get("/keys/alice");
        assert_eq!(st_self, 200, "{body_self}");
        let view_self = parse_json(&body_self);
        assert_eq!(view_self["wrapped_secret_key"], wrap_alice);
    }

    #[test]
    fn get_keys_unknown_or_invalid_user() {
        let client = start();
        let alice = client.register_and_login("alice");
        let _bob = client.register_and_login("bob");

        assert_eq!(alice.get("/keys/bob").0, 404);
        assert_eq!(alice.get("/keys/khong-ton-tai").0, 404);

        let too_long = "a".repeat(33);
        assert_eq!(alice.get(&format!("/keys/{too_long}")).0, 400);
        assert_eq!(alice.get("/keys/ten%25sai").0, 400);
    }

    #[test]
    fn envelope_sender_comes_from_the_token() {
        let client = start();
        let alice = client.register_and_login("alice");
        let bob = client.register_and_login("bob");

        alice.upload_dummy_note("note-sender");

        let payload = json!({
            "note_id": "note-sender",
            "recipient": "bob",
            "sender": "mallory",
            "ephemeral_public": B64.encode([0x51u8; 32]),
            "wrapped_key": B64.encode([0x52u8; 61]),
        });
        let (st, body) = alice.post("/envelopes", &payload);
        assert_eq!(st, 201, "{body}");

        let (st_list, body_list) = bob.get("/envelopes");
        assert_eq!(st_list, 200, "{body_list}");
        let envs = parse_json(&body_list)["envelopes"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0]["sender"], "alice");
    }

    #[test]
    fn envelope_flow_gives_recipient_access_and_nobody_else() {
        let client = start();
        let alice = client.register_and_login("alice");
        let bob = client.register_and_login("bob");
        let carol = client.register_and_login("carol");

        let note_blob = B64.encode([0x77u8; 45]);
        let (st_note, body_note) = alice.post(
            "/notes",
            &json!({
                "id": "note-shared",
                "name": "bi-mat.txt",
                "blob": note_blob,
                "wrapped_key": B64.encode([0x88u8; 61]),
            }),
        );
        assert_eq!(st_note, 201, "{body_note}");

        let eph_b64 = B64.encode([0x31u8; 32]);
        let wk_b64 = B64.encode([0x32u8; 61]);
        let (st_env, body_env) = alice.post(
            "/envelopes",
            &json!({
                "note_id": "note-shared",
                "recipient": "bob",
                "ephemeral_public": eph_b64,
                "wrapped_key": wk_b64,
            }),
        );
        assert_eq!(st_env, 201, "{body_env}");
        let env_id = parse_json(&body_env)["id"].as_str().unwrap().to_string();
        assert_eq!(env_id.len(), 22);
        assert!(
            env_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "id phong bi phai la base64url khong dem: {env_id}"
        );

        let (st_bob_env, body_bob_env) = bob.get("/envelopes");
        assert_eq!(st_bob_env, 200, "{body_bob_env}");
        let bob_envs = parse_json(&body_bob_env)["envelopes"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(bob_envs.len(), 1);
        assert_eq!(bob_envs[0]["id"], env_id);
        assert_eq!(bob_envs[0]["note_id"], "note-shared");
        assert_eq!(bob_envs[0]["sender"], "alice");
        assert_eq!(bob_envs[0]["ephemeral_public"], eph_b64);
        assert_eq!(bob_envs[0]["wrapped_key"], wk_b64);

        assert_eq!(
            parse_json(&alice.get("/envelopes").1)["envelopes"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert_eq!(
            parse_json(&carol.get("/envelopes").1)["envelopes"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

        let (st_bob_note, body_bob_note) = bob.get("/notes/note-shared");
        assert_eq!(st_bob_note, 200, "{body_bob_note}");
        let bob_note = parse_json(&body_bob_note);
        assert_eq!(bob_note["blob"], note_blob);
        assert_eq!(bob_note["wrapped_key"], "");

        // Server tra 404 (khong lo ghi chu co ton tai) cho nguoi khong phai chu va khong co phong bi.
        let (st_carol_note, _) = carol.get("/notes/note-shared");
        assert_eq!(st_carol_note, 404);
    }

    #[test]
    fn envelope_rejections() {
        let client = start();
        let alice = client.register_and_login("alice");
        let bob = client.register_and_login("bob");

        alice.upload_dummy_note("note-owned");

        // Khong phai chu ghi chu -> 404
        assert_eq!(
            bob.post("/envelopes", &valid_envelope_body("note-owned", "alice"))
                .0,
            404
        );
        // Ghi chu khong ton tai -> 404
        assert_eq!(
            alice
                .post("/envelopes", &valid_envelope_body("note-missing", "bob"))
                .0,
            404
        );
        // Nguoi nhan khong ton tai -> 404
        assert_eq!(
            alice
                .post("/envelopes", &valid_envelope_body("note-owned", "ghost"))
                .0,
            404
        );
        // Gui cho chinh minh -> 400
        assert_eq!(
            alice
                .post("/envelopes", &valid_envelope_body("note-owned", "alice"))
                .0,
            400
        );

        let valid_eph = B64.encode([0x22u8; 32]);
        let valid_wk = B64.encode([0x33u8; 61]);
        let bad_400_cases = [
            json!({ "note_id": "note-owned", "recipient": "bob", "ephemeral_public": B64.encode([1u8; 31]), "wrapped_key": valid_wk }),
            json!({ "note_id": "note-owned", "recipient": "bob", "ephemeral_public": B64.encode([1u8; 33]), "wrapped_key": valid_wk }),
            json!({ "note_id": "note-owned", "recipient": "bob", "ephemeral_public": valid_eph, "wrapped_key": B64.encode([2u8; 60]) }),
            json!({ "note_id": "note-owned", "recipient": "bob", "ephemeral_public": valid_eph, "wrapped_key": B64.encode([2u8; 62]) }),
            json!({ "note_id": "e2e-identity:alice", "recipient": "bob", "ephemeral_public": valid_eph, "wrapped_key": valid_wk }),
            json!({ "note_id": "", "recipient": "bob", "ephemeral_public": valid_eph, "wrapped_key": valid_wk }),
            json!({ "note_id": "note-owned", "recipient": "b".repeat(33), "ephemeral_public": valid_eph, "wrapped_key": valid_wk }),
            json!({ "note_id": "note-owned", "recipient": "bad%user", "ephemeral_public": valid_eph, "wrapped_key": valid_wk }),
        ];

        for payload in &bad_400_cases {
            let (status, body) = alice.post("/envelopes", payload);
            assert_eq!(status, 400, "phai tra 400 cho {payload}, nhan: {body}");
        }
    }

    #[test]
    fn envelope_ids_are_unique() {
        let client = start();
        let alice = client.register_and_login("alice");
        let _bob = client.register_and_login("bob");

        alice.upload_dummy_note("note-multi");

        let mut ids = HashSet::new();
        for _ in 0..5 {
            let (st, body) = alice.post("/envelopes", &valid_envelope_body("note-multi", "bob"));
            assert_eq!(st, 201, "{body}");
            let id = parse_json(&body)["id"].as_str().unwrap().to_string();
            ids.insert(id);
        }
        assert_eq!(ids.len(), 5);
    }

    fn seed_user_and_note(svc: &mut Service, username: &str, note_id: &str) {
        let secret = format!("seed-secret-{username}-0123456789");
        svc.register(username, SALT_16, secret.as_bytes()).unwrap();
        svc.store
            .put_note(StoredNote {
                id: note_id.to_string(),
                owner: username.to_string(),
                name: format!("{note_id}.txt"),
                blob: vec![7u8; 45],
                wrapped_key: vec![9u8; 61],
            })
            .unwrap();
    }

    #[test]
    fn envelope_per_pair_cap_returns_429_without_blocking_other_senders() {
        let mut svc = service();
        seed_user_and_note(&mut svc, "alice", "note-a");
        seed_user_and_note(&mut svc, "carol", "note-c");
        svc.register("bob", SALT_16, b"seed-secret-bob-0123456789")
            .unwrap();

        for idx in 0..32 {
            svc.store
                .put_envelope(Envelope {
                    id: format!("pre-pair-{idx:03}"),
                    note_id: "note-a".into(),
                    sender: "alice".into(),
                    recipient: "bob".into(),
                    ephemeral_public: vec![0x22u8; 32],
                    wrapped_key: vec![0x33u8; 61],
                })
                .unwrap();
        }

        let client = start_with(svc);
        let alice = client.login_user("alice", b"seed-secret-alice-0123456789");
        let carol = client.login_user("carol", b"seed-secret-carol-0123456789");

        let (st_alice, body_alice) =
            alice.post("/envelopes", &valid_envelope_body("note-a", "bob"));
        assert_eq!(st_alice, 429, "{body_alice}");

        let (st_carol, body_carol) =
            carol.post("/envelopes", &valid_envelope_body("note-c", "bob"));
        assert_eq!(st_carol, 201, "{body_carol}");
    }

    #[test]
    fn envelope_per_recipient_cap_returns_429_for_new_sender() {
        let mut svc = service();
        seed_user_and_note(&mut svc, "alice", "note-a");
        seed_user_and_note(&mut svc, "carol", "note-c");
        svc.register("bob", SALT_16, b"seed-secret-bob-0123456789")
            .unwrap();

        for idx in 0..256 {
            svc.store
                .put_envelope(Envelope {
                    id: format!("pre-inbox-{idx:03}"),
                    note_id: "note-a".into(),
                    sender: "alice".into(),
                    recipient: "bob".into(),
                    ephemeral_public: vec![0x22u8; 32],
                    wrapped_key: vec![0x33u8; 61],
                })
                .unwrap();
        }

        let client = start_with(svc);
        let carol = client.login_user("carol", b"seed-secret-carol-0123456789");

        let (st_carol, body_carol) =
            carol.post("/envelopes", &valid_envelope_body("note-c", "bob"));
        assert_eq!(st_carol, 429, "{body_carol}");
    }

    #[test]
    fn note_id_with_colon_is_rejected_so_identity_wrap_ids_stay_disjoint() {
        let client = start();
        let alice = client.register_and_login("alice");

        let body = json!({
            "id": "e2e-identity:alice",
            "name": "thu.txt",
            "blob": B64.encode([7u8; 45]),
            "wrapped_key": B64.encode([9u8; 61]),
        });
        let (status, resp) = alice.post("/notes", &body);
        assert_eq!(status, 400, "{resp}");
    }

    #[test]
    fn error_bodies_do_not_echo_key_material() {
        let client = start();
        let alice = client.register_and_login("alice");

        let bad_wrapped_b64 = B64.encode([0x5au8; 62]);
        let (st_wrap, body_wrap) = alice.put(
            "/keys",
            &json!({
                "public_key": B64.encode([0x11u8; 32]),
                "wrapped_secret_key": bad_wrapped_b64,
            }),
        );
        assert_eq!(st_wrap, 400, "{body_wrap}");
        assert!(
            !body_wrap.contains(&bad_wrapped_b64),
            "loi khong duoc chua wrapped_secret_key dau vao: {body_wrap}"
        );

        let bad_pub_b64 = B64.encode([0x6bu8; 33]);
        let (st_pub, body_pub) = alice.put(
            "/keys",
            &json!({
                "public_key": bad_pub_b64,
                "wrapped_secret_key": B64.encode([0x22u8; 61]),
            }),
        );
        assert_eq!(st_pub, 400, "{body_pub}");
        assert!(
            !body_pub.contains(&bad_pub_b64),
            "loi khong duoc chua public_key dau vao: {body_pub}"
        );
    }

    #[test]
    fn end_to_end_through_the_server() {
        let client = start();
        let mut sent_bodies: Vec<String> = Vec::new();

        // Alice va Bob dan xuat khoa that tu mat khau, dang ky va dang nhap.
        let salt_a = kdf::generate_salt().unwrap();
        let (mut login_a, mut master_a) =
            kdf::derive_login_and_master("alice-pass-2026!", &salt_a).unwrap();
        let salt_b = kdf::generate_salt().unwrap();
        let (mut login_b, mut master_b) =
            kdf::derive_login_and_master("bob-pass-2026!", &salt_b).unwrap();

        let reg_a = json!({
            "username": "alice",
            "kdf_salt": B64.encode(salt_a),
            "login_secret": B64.encode(login_a),
        });
        sent_bodies.push(reg_a.to_string());
        assert_eq!(client.post_anon("/register", &reg_a).0, 201);

        let reg_b = json!({
            "username": "bob",
            "kdf_salt": B64.encode(salt_b),
            "login_secret": B64.encode(login_b),
        });
        sent_bodies.push(reg_b.to_string());
        assert_eq!(client.post_anon("/register", &reg_b).0, 201);

        let alice = client.login_user("alice", &login_a);
        let bob = client.login_user("bob", &login_b);

        // Ca hai sinh cap khoa X25519 tinh, boc khoa bi mat bang master_key, gui PUT /keys.
        let (mut alice_sk, alice_pk) = e2e::generate_keypair().unwrap();
        let alice_wrapped_sk = e2e::wrap_identity_secret(&master_a, &alice_sk, "alice").unwrap();
        let put_a = json!({
            "public_key": B64.encode(alice_pk),
            "wrapped_secret_key": B64.encode(&alice_wrapped_sk),
        });
        sent_bodies.push(put_a.to_string());
        assert_eq!(alice.put("/keys", &put_a).0, 201);

        let (mut bob_sk, bob_pk) = e2e::generate_keypair().unwrap();
        let bob_wrapped_sk = e2e::wrap_identity_secret(&master_b, &bob_sk, "bob").unwrap();
        let put_b = json!({
            "public_key": B64.encode(bob_pk),
            "wrapped_secret_key": B64.encode(&bob_wrapped_sk),
        });
        sent_bodies.push(put_b.to_string());
        assert_eq!(bob.put("/keys", &put_b).0, 201);

        // Alice ma hoa ghi chu va tai len server.
        let note_id = "note-e2e-real-1";
        let plaintext = b"Noi dung bi mat chi Alice va Bob doc duoc.";
        let mut note_key = aead::generate_note_key().unwrap();
        let blob = aead::encrypt(&note_key, plaintext, note_id.as_bytes()).unwrap();
        let owner_wrapped_key = keywrap::wrap_key(&master_a, &note_key, note_id).unwrap();
        let post_note = json!({
            "id": note_id,
            "name": "secret.txt",
            "blob": B64.encode(&blob),
            "wrapped_key": B64.encode(&owner_wrapped_key),
        });
        sent_bodies.push(post_note.to_string());
        assert_eq!(alice.post("/notes", &post_note).0, 201);

        // Alice lay khoa cong khai cua Bob, tao khoa tam va khoa phien Auth, gui phong bi.
        let (st_bob_key, body_bob_key) = alice.get("/keys/bob");
        assert_eq!(st_bob_key, 200, "{body_bob_key}");
        let bob_key_json = parse_json(&body_bob_key);
        assert!(bob_key_json.get("wrapped_secret_key").is_none());
        let bob_pub_recv: [u8; 32] = B64
            .decode(bob_key_json["public_key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

        let (mut eph_sk, eph_pk) = e2e::generate_keypair().unwrap();
        let ctx = e2e::make_context(note_id, "alice", "bob");
        let mut session_a =
            e2e::derive_session_key_auth_send(&eph_sk, &alice_sk, &bob_pub_recv, &ctx).unwrap();
        let env_wrapped_key = keywrap::wrap_key(&session_a, &note_key, note_id).unwrap();

        let post_env = json!({
            "note_id": note_id,
            "recipient": "bob",
            "ephemeral_public": B64.encode(eph_pk),
            "wrapped_key": B64.encode(&env_wrapped_key),
        });
        sent_bodies.push(post_env.to_string());
        assert_eq!(alice.post("/envelopes", &post_env).0, 201);

        // Khong than yeu cau nao gui len server chua base64 cua khoa bi mat hay khoa phien.
        let forbidden = [
            B64.encode(note_key),
            B64.encode(session_a),
            B64.encode(alice_sk),
            B64.encode(bob_sk),
            B64.encode(eph_sk),
            B64.encode(master_a),
            B64.encode(master_b),
        ];
        for body in &sent_bodies {
            for secret_b64 in &forbidden {
                assert!(
                    !body.contains(secret_b64),
                    "yeu cau gui len server khong duoc chua khoa bi mat tran"
                );
            }
        }
        eph_sk.zeroize();
        session_a.zeroize();

        // Bob doc hop thu, go boc khoa tinh cua minh, lay khoa cong khai cua Alice, giai ma.
        let (st_inbox, body_inbox) = bob.get("/envelopes");
        assert_eq!(st_inbox, 200, "{body_inbox}");
        let envs = parse_json(&body_inbox)["envelopes"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(envs.len(), 1);
        let env = &envs[0];
        assert_eq!(env["note_id"], note_id);
        assert_eq!(env["sender"], "alice");
        let eph_pub_recv: [u8; 32] = B64
            .decode(env["ephemeral_public"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let env_wrapped_recv = B64.decode(env["wrapped_key"].as_str().unwrap()).unwrap();

        let (st_bob_self, body_bob_self) = bob.get("/keys/bob");
        assert_eq!(st_bob_self, 200, "{body_bob_self}");
        let bob_wrapped_recv = B64
            .decode(
                parse_json(&body_bob_self)["wrapped_secret_key"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let mut bob_sk_unwrapped =
            e2e::unwrap_identity_secret(&master_b, &bob_wrapped_recv, "bob").unwrap();

        let (st_alice_pub, body_alice_pub) = bob.get("/keys/alice");
        assert_eq!(st_alice_pub, 200, "{body_alice_pub}");
        let alice_pub_recv: [u8; 32] = B64
            .decode(parse_json(&body_alice_pub)["public_key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

        let mut session_b = e2e::derive_session_key_auth_recv(
            &bob_sk_unwrapped,
            &eph_pub_recv,
            &alice_pub_recv,
            &ctx,
        )
        .unwrap();
        let mut note_key_recv =
            keywrap::unwrap_key(&session_b, &env_wrapped_recv, note_id).unwrap();
        assert_eq!(note_key_recv, note_key);

        let (st_get_note, body_get_note) = bob.get(&format!("/notes/{note_id}"));
        assert_eq!(st_get_note, 200, "{body_get_note}");
        let note_json = parse_json(&body_get_note);
        assert_eq!(note_json["wrapped_key"], "");
        let blob_recv = B64.decode(note_json["blob"].as_str().unwrap()).unwrap();
        let decrypted = aead::decrypt(&note_key_recv, &blob_recv, note_id.as_bytes()).unwrap();
        assert_eq!(decrypted, plaintext);

        login_a.zeroize();
        login_b.zeroize();
        master_a.zeroize();
        master_b.zeroize();
        alice_sk.zeroize();
        bob_sk.zeroize();
        bob_sk_unwrapped.zeroize();
        note_key.zeroize();
        note_key_recv.zeroize();
        session_b.zeroize();
    }

    #[test]
    fn envelope_pair_cap_allows_exactly_the_limit() {
        let mut svc = service();
        seed_user_and_note(&mut svc, "alice", "note-a");
        svc.register("bob", SALT_16, b"seed-secret-bob-0123456789")
            .unwrap();

        for idx in 0..31 {
            svc.store
                .put_envelope(Envelope {
                    id: format!("pre-pair-lim-{idx:03}"),
                    note_id: "note-a".into(),
                    sender: "alice".into(),
                    recipient: "bob".into(),
                    ephemeral_public: vec![0x22u8; 32],
                    wrapped_key: vec![0x33u8; 61],
                })
                .unwrap();
        }

        let client = start_with(svc);
        let alice = client.login_user("alice", b"seed-secret-alice-0123456789");

        let (st_32, body_32) = alice.post("/envelopes", &valid_envelope_body("note-a", "bob"));
        assert_eq!(st_32, 201, "phong bi thu 32 phai duoc phep: {body_32}");

        let (st_33, body_33) = alice.post("/envelopes", &valid_envelope_body("note-a", "bob"));
        assert_eq!(st_33, 429, "phong bi thu 33 phai bi chan: {body_33}");
    }

    #[test]
    fn envelope_recipient_cap_allows_exactly_the_limit() {
        let mut svc = service();
        seed_user_and_note(&mut svc, "alice", "note-a");
        seed_user_and_note(&mut svc, "carol", "note-c");
        svc.register("bob", SALT_16, b"seed-secret-bob-0123456789")
            .unwrap();

        for idx in 0..255 {
            svc.store
                .put_envelope(Envelope {
                    id: format!("pre-inbox-lim-{idx:03}"),
                    note_id: "note-a".into(),
                    sender: "alice".into(),
                    recipient: "bob".into(),
                    ephemeral_public: vec![0x22u8; 32],
                    wrapped_key: vec![0x33u8; 61],
                })
                .unwrap();
        }

        let client = start_with(svc);
        let carol = client.login_user("carol", b"seed-secret-carol-0123456789");

        let (st_256, body_256) = carol.post("/envelopes", &valid_envelope_body("note-c", "bob"));
        assert_eq!(st_256, 201, "phong bi thu 256 phai duoc phep: {body_256}");

        let (st_257, body_257) = carol.post("/envelopes", &valid_envelope_body("note-c", "bob"));
        assert_eq!(st_257, 429, "phong bi thu 257 phai bi chan: {body_257}");
    }
}
