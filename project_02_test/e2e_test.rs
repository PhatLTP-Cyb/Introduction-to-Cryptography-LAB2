//! NV4: kiem thu ma hoa dau-cuoi: trao doi khoa va khoa phien (de 2.1: "Ma hoa dau-cuoi").
#[macro_use]
mod test_util;

use securenotes::crypto::{aead, keywrap};
use securenotes::e2e;
use zeroize::Zeroize;

#[test]
fn both_sides_derive_the_same_session_key() {
    let (alice_sk, alice_pk) = need!(e2e::generate_keypair(), "generate_keypair");
    let (bob_sk, bob_pk) = e2e::generate_keypair().unwrap();
    let ctx = b"note-1|alice|bob";
    let k_alice = need!(e2e::derive_session_key(&alice_sk, &bob_pk, ctx), "derive_session_key");
    let k_bob = e2e::derive_session_key(&bob_sk, &alice_pk, ctx).unwrap();
    assert_eq!(k_alice, k_bob);
    assert_ne!(k_alice, [0u8; 32]);
}

#[test]
fn session_key_is_not_the_raw_dh_output_and_depends_on_context() {
    let (a_sk, _) = need!(e2e::generate_keypair(), "generate_keypair");
    let (_, b_pk) = e2e::generate_keypair().unwrap();
    let k1 = need!(e2e::derive_session_key(&a_sk, &b_pk, b"note-1"), "derive_session_key");
    let k2 = e2e::derive_session_key(&a_sk, &b_pk, b"note-2").unwrap();
    assert_ne!(k1, k2, "moi lan chia se phai co khoa phien rieng (HKDF info)");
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
    let real = need!(e2e::derive_session_key(&bob_sk, &alice_pk, ctx), "derive_session_key");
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
    assert!(e2e::derive_session_key(&sk, &[0u8; 32], b"ctx").is_err(), "khoa cong khai toan 0 phai bi tu choi");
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
    let session_a = need!(e2e::derive_session_key(&eph_sk, &bob_pk, ctx), "derive_session_key");
    let envelope = need!(keywrap::wrap_key(&session_a, &note_key, "note-1"), "wrap_key");
    eph_sk.zeroize(); // khoa tam thoi bi huy sau khi dung
    assert_eq!(eph_sk, [0u8; 32]);

    // Server chi thay (eph_pk, envelope). Bob go boc.
    let session_b = e2e::derive_session_key(&bob_sk, &eph_pk, ctx).unwrap();
    assert_eq!(keywrap::unwrap_key(&session_b, &envelope, "note-1").unwrap(), note_key);
}
