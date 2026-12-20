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
