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
