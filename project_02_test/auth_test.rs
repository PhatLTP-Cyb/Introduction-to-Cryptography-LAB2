//! NV2: kiem thu xac thuc, gom ca cac truong hop loi (de 2.1: "Xac thuc").
#[macro_use]
mod test_util;

use securenotes::auth::{jwt, password};
use securenotes::server::Service;
use securenotes::Error;

const NOW: u64 = 1_800_000_000;

fn service() -> Service {
    Service::new(
        b"pepper-cua-test".to_vec(),
        b"jwt-secret-cua-test-du-dai-32-byte!!".to_vec(),
    )
}

#[test]
fn password_hash_and_verify() {
    let phc = need!(
        password::hash_password(b"login-secret", b"pepper"),
        "hash_password"
    );
    assert!(phc.starts_with("$argon2id$"), "phai dung Argon2id: {phc}");
    assert!(!phc.contains("login-secret"));
    assert!(password::verify_password(b"login-secret", b"pepper", &phc).unwrap());
    assert!(
        !password::verify_password(b"sai", b"pepper", &phc).unwrap(),
        "sai mat khau"
    );
    assert!(
        !password::verify_password(b"login-secret", b"pepper-khac", &phc).unwrap(),
        "sai pepper"
    );
}

#[test]
fn same_password_gives_different_hashes() {
    let a = need!(
        password::hash_password(b"giong-nhau", b"pepper"),
        "hash_password"
    );
    let b = password::hash_password(b"giong-nhau", b"pepper").unwrap();
    assert_ne!(
        a, b,
        "thieu salt ngau nhien: hai nguoi cung mat khau se co cung hash"
    );
}

#[test]
fn corrupt_hash_is_an_error_not_a_panic() {
    let r = password::verify_password(b"x", b"pepper", "khong-phai-PHC");
    if test_util::skip(&r, "verify_password") {
        return;
    }
    assert!(r.is_err());
}

#[test]
fn jwt_issue_and_verify() {
    let token = need!(
        jwt::issue_token(b"secret-32-byte-secret-32-byte-xx", "alice", 900, NOW),
        "issue_token"
    );
    let claims = jwt::verify_token(b"secret-32-byte-secret-32-byte-xx", &token, NOW + 10).unwrap();
    assert_eq!(claims.sub, "alice");
    assert_eq!(claims.exp, NOW + 900);
}

#[test]
fn jwt_rejects_expired_tampered_and_wrong_secret() {
    let secret = b"secret-32-byte-secret-32-byte-xx";
    let token = need!(jwt::issue_token(secret, "alice", 900, NOW), "issue_token");

    assert!(
        matches!(
            jwt::verify_token(secret, &token, NOW + 901),
            Err(Error::Auth(_))
        ),
        "het han"
    );
    assert!(
        matches!(
            jwt::verify_token(b"khoa-khac-khoa-khac-khoa-khac-xx", &token, NOW),
            Err(Error::Auth(_))
        ),
        "sai khoa"
    );

    // Sua phan payload: doi nguoi dung thanh "bob".
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let forged = format!(
        "{}.{}.{}",
        parts[0], "eyJzdWIiOiJib2IiLCJleHAiOjk5OTk5OTk5OTl9", parts[2]
    );
    assert!(
        matches!(jwt::verify_token(secret, &forged, NOW), Err(Error::Auth(_))),
        "payload bi sua"
    );

    // Token `alg: none`.
    let none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhbGljZSIsImV4cCI6OTk5OTk5OTk5OX0.";
    assert!(
        matches!(jwt::verify_token(secret, none, NOW), Err(Error::Auth(_))),
        "alg none phai bi tu choi"
    );

    assert!(jwt::verify_token(secret, "", NOW).is_err());
    assert!(jwt::verify_token(secret, "rac", NOW).is_err());
}

#[test]
fn register_login_flow() {
    let mut s = service();
    need!(
        s.register("alice", b"0123456789abcdef", b"login-secret-alice"),
        "Service::register"
    );

    let token = need!(
        s.login("alice", b"login-secret-alice", NOW),
        "Service::login"
    );
    assert_eq!(s.authenticate(&token, NOW + 1).unwrap(), "alice");
    assert!(
        s.authenticate(&token, NOW + 10_000).is_err(),
        "token het han"
    );
}

#[test]
fn register_errors() {
    let mut s = service();
    need!(
        s.register("alice", b"0123456789abcdef", b"x"),
        "Service::register"
    );
    assert_eq!(
        s.register("alice", b"0123456789abcdef", b"y"),
        Err(Error::Conflict),
        "trung ten"
    );
    assert!(
        matches!(
            s.register("", b"0123456789abcdef", b"y"),
            Err(Error::Invalid(_))
        ),
        "ten rong"
    );
    assert!(
        matches!(
            s.register("bob", b"0123456789abcdef", b""),
            Err(Error::Invalid(_))
        ),
        "secret rong"
    );
}

#[test]
fn login_errors_do_not_reveal_which_part_was_wrong() {
    let mut s = service();
    need!(
        s.register("alice", b"0123456789abcdef", b"dung"),
        "Service::register"
    );
    let wrong_pass = s.login("alice", b"sai", NOW).unwrap_err();
    let no_user = s.login("khong-ton-tai", b"dung", NOW).unwrap_err();
    assert!(matches!(wrong_pass, Error::Auth(_)));
    assert_eq!(
        wrong_pass, no_user,
        "sai ten va sai mat khau phai bao cung mot loi (chong do ten dang nhap)"
    );
}

#[test]
fn kdf_salt_does_not_reveal_whether_user_exists() {
    let mut s = service();
    need!(
        s.register("alice", b"0123456789abcdef", b"x"),
        "Service::register"
    );
    assert_eq!(s.kdf_salt("alice").unwrap(), b"0123456789abcdef");
    let fake1 = s.kdf_salt("khong-ton-tai").unwrap();
    let fake2 = s.kdf_salt("khong-ton-tai").unwrap();
    assert_eq!(
        fake1, fake2,
        "salt gia phai co dinh theo ten, neu khong ke tan cong phan biet duoc"
    );
    assert_eq!(fake1.len(), 16);
}
