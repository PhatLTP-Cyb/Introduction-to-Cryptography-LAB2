//! NV3: kiem thu link tam thoi (de 2.1: "Gioi han truy cap").
#[macro_use]
mod test_util;

use securenotes::share::{self, ShareRecord};
use securenotes::Error;

const NOW: u64 = 1_800_000_000;

fn record(max_views: Option<u32>) -> ShareRecord {
    ShareRecord {
        token: "tok".into(),
        note_id: "note-1".into(),
        owner: "alice".into(),
        expires_at: NOW + 60,
        max_views,
        views: 0,
        revoked: false,
        require_auth: false,
    }
}

#[test]
fn valid_link_is_accepted_and_counts_views() {
    let mut r = record(Some(3));
    need!(share::check_access(&mut r, NOW), "check_access");
    assert_eq!(r.views, 1);
    share::check_access(&mut r, NOW + 59).unwrap();
    assert_eq!(r.views, 2);
}

#[test]
fn expired_link_is_rejected() {
    let mut r = record(None);
    need!(share::check_access(&mut r, NOW + 59), "check_access");
    assert_eq!(share::check_access(&mut r, NOW + 60), Err(Error::Expired), "dung luc het han la het han");
    assert_eq!(share::check_access(&mut r, NOW + 100_000), Err(Error::Expired));
    assert_eq!(r.views, 1, "truy cap bi tu choi khong duoc tinh vao luot");
}

#[test]
fn view_limit_is_enforced() {
    let mut r = record(Some(2));
    need!(share::check_access(&mut r, NOW), "check_access");
    share::check_access(&mut r, NOW).unwrap();
    assert_eq!(share::check_access(&mut r, NOW), Err(Error::ViewLimit));
    assert_eq!(r.views, 2);
}

#[test]
fn unlimited_views_when_max_is_none() {
    let mut r = record(None);
    need!(share::check_access(&mut r, NOW), "check_access");
    for _ in 0..1000 {
        share::check_access(&mut r, NOW).unwrap();
    }
}

#[test]
fn revoked_link_is_rejected_even_if_still_valid() {
    let mut r = record(None);
    r.revoked = true;
    let res = share::check_access(&mut r, NOW);
    if test_util::skip(&res, "check_access") {
        return;
    }
    assert_eq!(res, Err(Error::Revoked));
}

#[test]
fn tokens_are_random_and_long_enough() {
    let a = need!(share::new_share_token(), "new_share_token");
    let b = share::new_share_token().unwrap();
    assert_ne!(a, b);
    assert!(a.len() >= 22, "can it nhat 128 bit entropy (22 ky tu base64url)");
    assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'), "token dung duoc trong URL: {a}");
}

#[test]
fn url_round_trip_and_key_stays_in_fragment() {
    let key = [7u8; 32];
    let url = need!(share::build_url("http://127.0.0.1:8080", "tok123", &key), "build_url");
    let (before_fragment, fragment) = url.split_once('#').expect("khoa phai nam sau dau #");
    assert!(!fragment.is_empty());
    assert!(before_fragment.ends_with("/s/tok123"), "duong dan: {before_fragment}");
    // Phan gui len server (truoc #) khong duoc chua khoa duoi bat ky dang nao.
    assert!(!before_fragment.contains(fragment));
    let (token, k) = share::parse_url(&url).unwrap();
    assert_eq!(token, "tok123");
    assert_eq!(k, key);
}

#[test]
fn malformed_urls_are_rejected() {
    let key = [7u8; 32];
    let url = need!(share::build_url("http://h", "tok", &key), "build_url");
    let no_fragment = url.split('#').next().unwrap();
    assert!(matches!(share::parse_url(no_fragment), Err(Error::Invalid(_))), "thieu #khoa");
    assert!(matches!(share::parse_url("http://h/s/tok#!!!khong-phai-base64"), Err(Error::Invalid(_))));
    assert!(matches!(share::parse_url("http://h/s/tok#QUJD"), Err(Error::Invalid(_))), "khoa sai do dai");
    assert!(matches!(share::parse_url("http://h/khac/tok#QUJD"), Err(Error::Invalid(_))), "sai dang duong dan");
    assert!(share::parse_url("").is_err());
}

// ---- NV3: test bo sung (dac ta chat) ----
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::collections::HashSet;

const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn good_fragment() -> String {
    let url = share::build_url("http://h", "tok", &[7u8; 32]).unwrap();
    url.split_once('#').unwrap().1.to_string()
}

#[test]
fn token_is_22_chars_16_bytes_and_unique_over_1000() {
    let first = need!(share::new_share_token(), "new_share_token");
    assert_eq!(first.len(), 22);
    assert_eq!(URL_SAFE_NO_PAD.decode(&first).unwrap().len(), 16);
    let mut seen = HashSet::new();
    seen.insert(first);
    for _ in 0..999 {
        let t = share::new_share_token().unwrap();
        assert_eq!(t.len(), 22);
        assert!(t.bytes().all(|b| B64.as_bytes().contains(&b)), "ky tu la: {t}");
        assert!(seen.insert(t), "token trung");
    }
}

#[test]
fn check_order_revoked_then_expired_then_view_limit() {
    let mut r = record(Some(1));
    r.views = 1;
    r.revoked = true;
    let res = share::check_access(&mut r, NOW + 1000);
    if test_util::skip(&res, "check_access") {
        return;
    }
    assert_eq!(res, Err(Error::Revoked));
    r.revoked = false;
    assert_eq!(share::check_access(&mut r, NOW + 1000), Err(Error::Expired));
    assert_eq!(share::check_access(&mut r, NOW), Err(Error::ViewLimit));
    assert_eq!(r.views, 1, "truy cap bi tu choi khong doi views");
}

#[test]
fn max_views_zero_is_always_rejected() {
    let mut r = record(Some(0));
    let res = share::check_access(&mut r, NOW);
    if test_util::skip(&res, "check_access") {
        return;
    }
    assert_eq!(res, Err(Error::ViewLimit));
    assert_eq!(r.views, 0);
}

#[test]
fn views_overflow_is_not_reported_as_success() {
    let mut r = record(None);
    r.views = u32::MAX;
    let res = share::check_access(&mut r, NOW);
    if test_util::skip(&res, "check_access") {
        return;
    }
    assert_eq!(res, Err(Error::ViewLimit));
    assert_eq!(r.views, u32::MAX);
}

#[test]
fn key_is_not_in_path_and_round_trips_for_varied_keys() {
    let mut ascending = [0u8; 32];
    for (i, b) in ascending.iter_mut().enumerate() {
        *b = i as u8;
    }
    for key in [[0u8; 32], [0xFFu8; 32], [0xABu8; 32], ascending] {
        let url = need!(share::build_url("http://127.0.0.1:8080", "tok_en-1", &key), "build_url");
        let (before, _) = url.split_once('#').unwrap();
        assert!(!before.contains(&URL_SAFE_NO_PAD.encode(key)));
        let (t, k) = share::parse_url(&url).unwrap();
        assert_eq!(t, "tok_en-1");
        assert_eq!(k, key);
    }
}

#[test]
fn build_url_normalizes_base_and_rejects_bad_input() {
    let key = [7u8; 32];
    let url = need!(share::build_url("http://h/", "tok", &key), "build_url");
    assert!(url.starts_with("http://h/s/tok#"), "khong duoc co //s/: {url}");
    assert!(matches!(share::build_url("", "tok", &key), Err(Error::Invalid(_))));
    assert!(matches!(share::build_url("/", "tok", &key), Err(Error::Invalid(_))));
    assert!(matches!(share::build_url("http://h", "", &key), Err(Error::Invalid(_))));
    assert!(matches!(share::build_url("http://h", "a/b", &key), Err(Error::Invalid(_))));
    assert!(matches!(share::build_url("http://h#x", "tok", &key), Err(Error::Invalid(_))));
}

#[test]
fn strict_parse_rejects_variants() {
    let frag = good_fragment();
    assert_eq!(frag.len(), 43);
    let bad = [
        format!("http://h/s/tok#{frag}="),
        format!("http://h/s/tok#{frag}#{frag}"),
        format!("http://h/s/tok?x=1#{frag}"),
        format!("http://h/s/tok#{} ", frag),
        format!("http://h/s/tok# {frag}"),
        format!("http://h/s/tok#{}", &frag[..42]),
        format!("http://h/s/tok#{frag}A"),
        format!("http://h/s/#{frag}"),
        format!("http://h/s/to k#{frag}"),
        format!("http://h/s/a/b#{frag}"),
        format!("/s/tok#{frag}"),
        format!("http://h/tok#{frag}"),
        "http://h/s/tok#".to_string(),
    ];
    for u in bad {
        assert!(matches!(share::parse_url(&u), Err(Error::Invalid(_))), "phai tu choi: {u}");
    }
}

#[test]
fn non_canonical_key_is_rejected() {
    let frag = good_fragment();
    let last = frag.chars().last().unwrap();
    let idx = B64.find(last).unwrap();
    let tampered = B64.chars().nth(idx | 1).unwrap();
    assert_ne!(last, tampered);
    let url = format!("http://h/s/tok#{}{}", &frag[..42], tampered);
    assert!(matches!(share::parse_url(&url), Err(Error::Invalid(_))), "bit thua phai bi tu choi");
}

#[test]
fn parse_errors_do_not_leak_key_material() {
    let frag = good_fragment();
    for u in [format!("http://h/s/tok#{frag}="), format!("http://h/khac/tok#{frag}"), format!("http://h/s/t k#{frag}")] {
        let e = share::parse_url(&u).unwrap_err();
        assert!(!format!("{e}").contains(&frag));
        assert!(!format!("{e:?}").contains(&frag));
    }
}