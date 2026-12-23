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
    assert_ne!(
        fake1,
        s.kdf_salt("ten-khac").unwrap(),
        "moi ten mot salt gia rieng"
    );

    // Server khac pepper cho salt gia khac: ke khong co pepper khong tinh truoc duoc.
    let other = Service::new(
        b"pepper-khac-cua-test".to_vec(),
        b"jwt-secret-cua-test-du-dai-32-byte!!".to_vec(),
    );
    assert_ne!(fake1, other.kdf_salt("khong-ton-tai").unwrap());
}

// ----- Bo sung cua NV2: kiem tra dau vao, token, kho luu tru, HTTP -----

#[test]
fn register_validates_username_and_salt() {
    let mut s = service();
    let salt = b"0123456789abcdef";
    let too_long = "x".repeat(33);
    for bad in ["co dau cach", "a/b", "ten?x", too_long.as_str(), "tên"] {
        let r = s.register(bad, salt, b"x");
        if test_util::skip(&r, "Service::register") {
            return;
        }
        assert!(
            matches!(r, Err(Error::Invalid(_))),
            "ten `{bad}` phai bi tu choi"
        );
    }
    assert!(
        matches!(s.register("bob", b"ngan", b"x"), Err(Error::Invalid(_))),
        "salt ngan"
    );
    assert!(
        matches!(s.register("bob", &[0u8; 17], b"x"), Err(Error::Invalid(_))),
        "salt phai dung 16 byte"
    );
    assert!(s.register("bob.nguyen_2-x", salt, b"x").is_ok());
}

#[test]
fn password_hash_does_not_contain_pepper_or_secret() {
    let phc = need!(
        password::hash_password(b"login-secret-dai", b"pepper-bi-mat"),
        "hash_password"
    );
    assert!(!phc.contains("pepper-bi-mat") && !phc.contains("login-secret-dai"));
    // Chuoi PHC dung thuat toan khac (vi du argon2i) khong duoc chap nhan.
    let downgraded = phc.replacen("$argon2id$", "$argon2i$", 1);
    assert!(password::verify_password(b"login-secret-dai", b"pepper-bi-mat", &downgraded).is_err());
}

#[test]
fn jwt_rejects_token_at_exact_expiry_and_other_algorithms() {
    let secret = b"secret-32-byte-secret-32-byte-xx";
    let token = need!(jwt::issue_token(secret, "alice", 900, NOW), "issue_token");
    assert!(jwt::verify_token(secret, &token, NOW + 899).is_ok());
    assert!(
        jwt::verify_token(secret, &token, NOW + 900).is_err(),
        "now == exp tinh la het han"
    );

    // Header doi sang HS512 ({"alg":"HS512","typ":"JWT"}) nhung giu chu ky cu: phai bi tu choi.
    let parts: Vec<&str> = token.split('.').collect();
    let hs512 = format!(
        "eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9.{}.{}",
        parts[1], parts[2]
    );
    assert!(matches!(
        jwt::verify_token(secret, &hs512, NOW),
        Err(Error::Auth(_))
    ));
}

#[test]
fn authenticate_rejects_token_from_other_server() {
    let mut s = service();
    need!(
        s.register("alice", b"0123456789abcdef", b"dung"),
        "Service::register"
    );
    let foreign =
        jwt::issue_token(b"khoa-cua-server-khac-khoa-khac-xx", "alice", 900, NOW).unwrap();
    assert!(matches!(s.authenticate(&foreign, NOW), Err(Error::Auth(_))));
    // Token dung chu ky nhung cho nguoi dung khong ton tai.
    let ghost = jwt::issue_token(b"jwt-secret-cua-test-du-dai-32-byte!!", "ma", 900, NOW).unwrap();
    assert!(matches!(s.authenticate(&ghost, NOW), Err(Error::Auth(_))));
}

mod store_tests {
    use super::*;
    use securenotes::server::store::{Store, StoredNote};
    use securenotes::share::ShareRecord;

    fn note(id: &str, owner: &str) -> StoredNote {
        StoredNote {
            id: id.into(),
            owner: owner.into(),
            name: format!("{id}.txt"),
            blob: vec![0xAB; 40],
            wrapped_key: vec![0xCD; 61],
        }
    }

    fn share(
        token: &str,
        note_id: &str,
        owner: &str,
        expires_at: u64,
        max_views: Option<u32>,
    ) -> ShareRecord {
        ShareRecord {
            token: token.into(),
            note_id: note_id.into(),
            owner: owner.into(),
            expires_at,
            max_views,
            views: 0,
            revoked: false,
            require_auth: false,
        }
    }

    #[test]
    fn notes_crud_and_ownership() {
        let mut st = Store::default();
        need!(st.put_note(note("n1", "alice")), "Store::put_note");
        st.put_note(note("n2", "alice")).unwrap();
        st.put_note(note("n3", "bob")).unwrap();
        assert_eq!(
            st.put_note(note("n1", "bob")),
            Err(Error::Conflict),
            "khong ghi de ghi chu da co"
        );

        assert_eq!(st.get_note("n1").unwrap(), note("n1", "alice"));
        assert_eq!(st.get_note("khong-co"), Err(Error::NotFound));
        let ids: Vec<String> = st
            .list_notes("alice")
            .unwrap()
            .into_iter()
            .map(|n| n.id)
            .collect();
        assert_eq!(ids, ["n1", "n2"]);

        assert_eq!(
            st.delete_note("bob", "n1"),
            Err(Error::NotFound),
            "khong xoa duoc ghi chu nguoi khac"
        );
        st.delete_note("alice", "n1").unwrap();
        assert_eq!(st.get_note("n1"), Err(Error::NotFound));
    }

    #[test]
    fn deleting_note_removes_its_shares() {
        let mut st = Store::default();
        need!(st.put_note(note("n1", "alice")), "Store::put_note");
        st.put_note(note("n2", "alice")).unwrap();
        st.put_share(share("t1", "n1", "alice", NOW + 60, None))
            .unwrap();
        st.put_share(share("t2", "n2", "alice", NOW + 60, None))
            .unwrap();
        st.delete_note("alice", "n1").unwrap();
        assert_eq!(
            st.get_share_mut("t1").err(),
            Some(Error::Revoked),
            "link cua ghi chu da xoa phai bao da thu hoi"
        );
        assert!(st
            .list_shares("alice")
            .unwrap()
            .iter()
            .all(|s| s.token != "t1"));
        assert!(st.get_share_mut("t2").is_ok());
    }

    #[test]
    fn shares_owner_checks_and_removal() {
        let mut st = Store::default();
        need!(st.put_note(note("n1", "alice")), "Store::put_note");
        assert_eq!(
            st.put_share(share("t1", "n1", "bob", NOW + 60, None)),
            Err(Error::NotFound),
            "chia se ghi chu nguoi khac"
        );
        assert_eq!(
            st.put_share(share("t1", "khong-co", "alice", NOW + 60, None)),
            Err(Error::NotFound)
        );
        st.put_share(share("t1", "n1", "alice", NOW + 60, Some(2)))
            .unwrap();
        assert_eq!(
            st.put_share(share("t1", "n1", "alice", NOW + 60, None)),
            Err(Error::Conflict)
        );

        st.get_share_mut("t1").unwrap().views += 1;
        assert_eq!(
            st.list_shares("alice").unwrap()[0].views,
            1,
            "get_share_mut phai sua ban ghi that"
        );
        assert!(st.list_shares("bob").unwrap().is_empty());

        assert_eq!(
            st.remove_share("bob", "t1"),
            Err(Error::NotFound),
            "khong huy duoc link nguoi khac"
        );
        st.remove_share("alice", "t1").unwrap();
        assert_eq!(st.remove_share("alice", "t1"), Err(Error::NotFound));
        assert_eq!(
            st.get_share_mut("t1").err(),
            Some(Error::Revoked),
            "link da huy phai bao da thu hoi (410), khong phai khong co (404)"
        );
    }

    #[test]
    fn purge_removes_expired_used_up_and_revoked_links() {
        let mut st = Store::default();
        need!(st.put_note(note("n1", "alice")), "Store::put_note");
        st.put_share(share("con-han", "n1", "alice", NOW + 10, None))
            .unwrap();
        st.put_share(share("vua-het", "n1", "alice", NOW, None))
            .unwrap();
        st.put_share(share("het-luot", "n1", "alice", NOW + 10, Some(1)))
            .unwrap();
        st.put_share(share("thu-hoi", "n1", "alice", NOW + 10, None))
            .unwrap();
        st.get_share_mut("het-luot").unwrap().views = 1;
        st.get_share_mut("thu-hoi").unwrap().revoked = true;

        assert_eq!(need!(st.purge_expired(NOW), "Store::purge_expired"), 3);
        let left: Vec<String> = st
            .list_shares("alice")
            .unwrap()
            .into_iter()
            .map(|s| s.token)
            .collect();
        assert_eq!(left, ["con-han"]);
        assert_eq!(st.purge_expired(NOW).unwrap(), 0);
        assert_eq!(st.purge_expired(NOW + 10).unwrap(), 1);
    }

    #[test]
    fn purged_links_still_report_why_for_a_while() {
        use securenotes::server::store::GONE_SHARE_SECS;
        let mut st = Store::default();
        need!(st.put_note(note("n1", "alice")), "Store::put_note");
        st.put_share(share("het-han", "n1", "alice", NOW, None))
            .unwrap();
        st.put_share(share("het-luot", "n1", "alice", NOW + 10, Some(1)))
            .unwrap();
        st.put_share(share("thu-hoi", "n1", "alice", NOW + 10, None))
            .unwrap();
        st.put_share(share("huy", "n1", "alice", NOW + 10, None))
            .unwrap();
        st.get_share_mut("het-luot").unwrap().views = 1;
        st.get_share_mut("thu-hoi").unwrap().revoked = true;
        st.remove_share("alice", "huy").unwrap();

        // Truoc day link bi don sau toi da 30 giay va nguoi mo link nhan 404 thay vi 410.
        need!(st.purge_expired(NOW), "Store::purge_expired");
        assert_eq!(st.get_share_mut("het-han").err(), Some(Error::Expired));
        assert_eq!(st.get_share_mut("het-luot").err(), Some(Error::ViewLimit));
        assert_eq!(st.get_share_mut("thu-hoi").err(), Some(Error::Revoked));
        assert_eq!(st.get_share_mut("huy").err(), Some(Error::Revoked));
        assert_eq!(st.get_share_mut("khong-co").err(), Some(Error::NotFound));
        assert_eq!(
            st.put_share(share("het-han", "n1", "alice", NOW + 99, None)),
            Err(Error::Conflict),
            "token cua link cu khong duoc dung lai"
        );

        // Het thoi gian nho ly do thi quen han.
        assert_eq!(st.purge_expired(NOW + GONE_SHARE_SECS - 1).unwrap(), 0);
        assert_eq!(st.purge_expired(NOW + GONE_SHARE_SECS).unwrap(), 4);
        for t in ["het-han", "het-luot", "thu-hoi", "huy"] {
            assert_eq!(st.get_share_mut(t).err(), Some(Error::NotFound), "{t}");
        }
    }

    #[test]
    fn failed_save_rolls_back_unsaved_changes() {
        let dir = std::env::temp_dir().join(format!("securenotes-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server-data.json");
        let mut st = Store::open(&path).unwrap();
        need!(st.put_note(note("n1", "alice")), "Store::put_note");
        st.save_or_rollback().unwrap();

        // Chan ghi: dat mot thu muc trung ten tep tam.
        let blocker = dir.join("server-data.json.tmp");
        std::fs::create_dir_all(&blocker).unwrap();
        st.put_note(note("n2", "alice")).unwrap();
        assert!(st.save_or_rollback().is_err());
        assert_eq!(
            st.get_note("n2"),
            Err(Error::NotFound),
            "luu loi thi thay doi chua luu phai bi bo, khong con trong bo nho"
        );
        assert!(
            st.get_note("n1").is_ok(),
            "du lieu da luu truoc do con nguyen"
        );

        std::fs::remove_dir(&blocker).unwrap();
        st.put_note(note("n2", "alice")).unwrap();
        st.save_or_rollback().unwrap();
        assert!(Store::open(&path).unwrap().get_note("n2").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn data_file_round_trip_without_secrets() {
        let dir = std::env::temp_dir().join(format!("securenotes-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server-data.json");
        let _ = std::fs::remove_file(&path);

        let mut s = service();
        s.store = Store::open(&path).unwrap();
        need!(
            s.register("alice", b"0123456789abcdef", b"login-secret-rat-bi-mat"),
            "Service::register"
        );
        need!(s.store.put_note(note("n1", "alice")), "Store::put_note");
        s.store
            .put_share(share("t1", "n1", "alice", NOW + 60, Some(3)))
            .unwrap();
        s.store
            .put_share(share("t2", "n1", "alice", NOW + 60, None))
            .unwrap();
        s.store.remove_share("alice", "t2").unwrap();
        // Khoa bi mat X25519 da boc cua NV4: chi luu cho nguoi dung co that, khong nhan rong.
        assert_eq!(
            s.store.put_wrapped_secret_key("khong-co", vec![1; 61]),
            Err(Error::NotFound)
        );
        assert!(matches!(
            s.store.put_wrapped_secret_key("alice", Vec::new()),
            Err(Error::Invalid(_))
        ));
        s.store
            .put_wrapped_secret_key("alice", vec![0x5A; 61])
            .unwrap();
        s.store.save().unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("login-secret-rat-bi-mat"),
            "tep du lieu khong duoc chua login_secret"
        );
        assert!(
            !text.contains("pepper-cua-test"),
            "tep du lieu khong duoc chua pepper"
        );
        assert!(text.contains("$argon2id$"));

        // Mo lai tu tep: du lieu con nguyen, dang nhap duoc.
        let mut s2 = service();
        s2.store = Store::open(&path).unwrap();
        assert_eq!(s2.store.get_note("n1").unwrap(), note("n1", "alice"));
        assert_eq!(s2.store.list_shares("alice").unwrap()[0].max_views, Some(3));
        assert_eq!(s2.store.get_share_mut("t2").err(), Some(Error::Revoked));
        assert_eq!(
            s2.store.get_wrapped_secret_key("alice").unwrap(),
            vec![0x5A; 61]
        );
        assert!(s2.login("alice", b"login-secret-rat-bi-mat", NOW).is_ok());

        std::fs::write(&path, "{ khong phai json").unwrap();
        assert!(
            Store::open(&path).is_err(),
            "tep hong phai bao loi, khong am tham bat dau rong"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

mod http_tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use securenotes::server::http;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    /// Bo qua khi phan NV2 chua cai (giong cac test khac).
    fn nv2_ready() -> bool {
        !test_util::skip(
            &service().register("x", b"0123456789abcdef", b"x"),
            "Service::register",
        )
    }

    /// Mo server that tren cong ngau nhien, tra ve dia chi.
    fn start_addr() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Tao `Service` (co mot lan Argon2) truoc, de server san sang nhan ket noi khi ham tra ve.
        let svc = service();
        std::thread::spawn(move || http::serve_on(svc, listener));
        addr
    }

    fn start() -> String {
        format!("http://{}", start_addr())
    }

    /// Gui yeu cau HTTP tho (khong qua ureq, de gui duoc yeu cau sai), tra ve toan bo tra loi.
    fn raw(addr: SocketAddr, request: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Server co the tra loi va dong truoc khi nhan het (413, 431): bo qua loi ghi.
        let _ = s.write_all(request);
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    fn post(
        url: &str,
        token: Option<&str>,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, u16> {
        let mut req = ureq::post(url).header("Content-Type", "application/json");
        if let Some(t) = token {
            req = req.header("Authorization", format!("Bearer {t}"));
        }
        match req.send(body.to_string()) {
            Ok(mut r) => Ok(serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap()),
            Err(ureq::Error::StatusCode(c)) => Err(c),
            Err(e) => panic!("{e}"),
        }
    }

    fn get(url: &str, token: Option<&str>) -> Result<serde_json::Value, u16> {
        let mut req = ureq::get(url);
        if let Some(t) = token {
            req = req.header("Authorization", format!("Bearer {t}"));
        }
        match req.call() {
            Ok(mut r) => Ok(serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap()),
            Err(ureq::Error::StatusCode(c)) => Err(c),
            Err(e) => panic!("{e}"),
        }
    }

    fn delete(url: &str, token: &str) -> Result<(), u16> {
        match ureq::delete(url)
            .header("Authorization", format!("Bearer {token}"))
            .call()
        {
            Ok(_) => Ok(()),
            Err(ureq::Error::StatusCode(c)) => Err(c),
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn register_login_upload_download_delete_over_http() {
        if !nv2_ready() {
            return;
        }
        let base = start();
        let salt = B64.encode(b"0123456789abcdef");
        let secret = B64.encode(b"login-secret-alice");

        post(
            &format!("{base}/register"),
            None,
            serde_json::json!({"username": "alice", "kdf_salt": salt, "login_secret": secret}),
        )
        .unwrap();
        assert_eq!(
            post(
                &format!("{base}/register"),
                None,
                serde_json::json!({"username": "alice", "kdf_salt": salt, "login_secret": secret})
            ),
            Err(409)
        );
        assert_eq!(
            get(&format!("{base}/salt?user=alice"), None).unwrap()["kdf_salt"],
            salt
        );
        let fake = get(&format!("{base}/salt?user=khong-ton-tai"), None).unwrap();
        assert_eq!(
            B64.decode(fake["kdf_salt"].as_str().unwrap())
                .unwrap()
                .len(),
            16
        );

        assert_eq!(
            post(
                &format!("{base}/login"),
                None,
                serde_json::json!({"username": "alice", "login_secret": B64.encode(b"sai")})
            ),
            Err(401)
        );
        let login = post(
            &format!("{base}/login"),
            None,
            serde_json::json!({"username": "alice", "login_secret": secret}),
        )
        .unwrap();
        let token = login["token"].as_str().unwrap().to_string();

        // Khong co token hoac token rac -> 401.
        assert_eq!(get(&format!("{base}/notes"), None), Err(401));
        assert_eq!(get(&format!("{base}/notes"), Some("rac")), Err(401));

        let blob = B64.encode([7u8; 45]);
        let wk = B64.encode([9u8; 61]);
        let note = serde_json::json!({"id": "note-1", "name": "ghichu.txt", "blob": blob, "wrapped_key": wk});
        post(&format!("{base}/notes"), Some(&token), note.clone()).unwrap();
        assert_eq!(post(&format!("{base}/notes"), Some(&token), note), Err(409));
        assert_eq!(
            post(
                &format!("{base}/notes"),
                Some(&token),
                serde_json::json!({"id": "../x", "name": "a", "blob": blob, "wrapped_key": wk})
            ),
            Err(400)
        );

        let list = get(&format!("{base}/notes"), Some(&token)).unwrap();
        assert_eq!(list["notes"][0]["id"], "note-1");
        assert_eq!(list["notes"][0]["size"], 45);
        let got = get(&format!("{base}/notes/note-1"), Some(&token)).unwrap();
        assert_eq!(got["blob"], blob);
        assert_eq!(got["wrapped_key"], wk);

        // Nguoi khac khong doc, khong xoa duoc ghi chu cua alice.
        post(
            &format!("{base}/register"),
            None,
            serde_json::json!({"username": "bob", "kdf_salt": salt, "login_secret": secret}),
        )
        .unwrap();
        let bob = post(
            &format!("{base}/login"),
            None,
            serde_json::json!({"username": "bob", "login_secret": secret}),
        )
        .unwrap();
        let bob = bob["token"].as_str().unwrap();
        assert_eq!(get(&format!("{base}/notes/note-1"), Some(bob)), Err(404));
        assert_eq!(delete(&format!("{base}/notes/note-1"), bob), Err(404));

        delete(&format!("{base}/notes/note-1"), &token).unwrap();
        assert_eq!(get(&format!("{base}/notes/note-1"), Some(&token)), Err(404));
        assert_eq!(get(&format!("{base}/khong-co"), None), Err(404));
    }

    #[test]
    fn oversized_or_malformed_requests_are_rejected_and_server_survives() {
        if !nv2_ready() {
            return;
        }
        let addr = start_addr();
        let status = |req: &[u8]| raw(addr, req).lines().next().unwrap_or("").to_string();

        // Truoc day `Content-Length` cuc lon lam sap ca server (tiny_http cap phat theo so nay).
        let cases: [(&[u8], &str); 6] = [
            (
                b"POST /register HTTP/1.1\r\nHost: t\r\nContent-Length: 100000000000000\r\n\r\n",
                "413",
            ),
            (
                b"POST /register HTTP/1.1\r\nHost: t\r\nContent-Length: 99999999999999999999999999\r\n\r\n",
                "413",
            ),
            (
                b"POST /register HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                "411",
            ),
            (
                b"POST /register HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
                "400",
            ),
            (
                b"POST /register HTTP/1.1\r\nHost: t\r\nContent-Length: -1\r\n\r\n",
                "400",
            ),
            (b"khong phai http\r\n\r\n", "400"),
        ];
        for (req, want) in cases {
            let got = status(req);
            assert!(
                got.starts_with(&format!("HTTP/1.1 {want}")),
                "{}: {got}",
                String::from_utf8_lossy(req)
            );
        }
        let mut big = b"GET /salt?user=a HTTP/1.1\r\nX-Pad: ".to_vec();
        big.extend(vec![b'a'; 20_000]);
        big.extend(b"\r\n\r\n");
        assert!(status(&big).starts_with("HTTP/1.1 431"));

        // Server van song sau tat ca cac yeu cau tren.
        assert!(
            status(b"GET /salt?user=alice HTTP/1.1\r\nHost: t\r\n\r\n").starts_with("HTTP/1.1 200")
        );
    }

    #[test]
    fn slow_client_does_not_block_other_clients() {
        if !nv2_ready() {
            return;
        }
        let addr = start_addr();
        // Client cham: khai than 2000 byte roi im lang (truoc day lam treo ca server).
        let mut slow = TcpStream::connect(addr).unwrap();
        slow.write_all(b"POST /login HTTP/1.1\r\nHost: t\r\nContent-Length: 2000\r\n\r\n")
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));

        let started = Instant::now();
        let resp = raw(addr, b"GET /salt?user=alice HTTP/1.1\r\nHost: t\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        // Neu bi chan, client nay phai doi it nhat 10 giay (server cho client cham toi da 10 giay).
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "client khac bi chan {:?}",
            started.elapsed()
        );
        drop(slow);
    }

    #[test]
    fn client_dripping_after_response_is_cut_off() {
        if !nv2_ready() {
            return;
        }
        let addr = start_addr();
        // Kich ban review PR #22: nhan tra loi roi gui tiep tung byte. Truoc day server doc bo
        // den 64 KiB, moi byte gia han them 1 giay, nen giu duoc luong xu ly ~18 gio.
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"GET //x HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        assert!(resp.starts_with(b"HTTP/1.1 400"));

        let started = Instant::now();
        let mut cut_off = None;
        while started.elapsed() < Duration::from_secs(15) {
            // Server da dong ket noi thi he dieu hanh tra RST, lan gui sau bao loi.
            if s.write_all(b"x").is_err() {
                cut_off = Some(started.elapsed());
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let cut_off = cut_off.expect("server van giu ket noi sau 15 giay");
        assert!(
            cut_off < http::DRAIN_DEADLINE + Duration::from_secs(5),
            "server giu ket noi {cut_off:?}"
        );
    }

    #[test]
    fn one_ip_cannot_take_every_connection() {
        if !nv2_ready() {
            return;
        }
        let addr = start_addr();
        // Du MAX_CONNECTIONS_PER_IP ket noi chua gui het header (server cho moi ket noi toi da
        // 10 giay). Server nhan ket noi theo thu tu nen ca nhom duoc nhan truoc ket noi sau.
        let hogs: Vec<TcpStream> = (0..http::MAX_CONNECTIONS_PER_IP)
            .map(|_| {
                let mut s = TcpStream::connect(addr).unwrap();
                s.write_all(b"GET /salt?user=a HTTP/1.1\r\n").unwrap();
                s
            })
            .collect();
        // Ket noi tiep theo tu cung dia chi bi tu choi ngay. Khong gui gi de server dong
        // ket noi em (gui roi bi dong khi chua doc thi co the mat tra loi vi RST).
        let resp = raw(addr, b"");
        assert!(resp.starts_with("HTTP/1.1 429"), "{resp}");

        // Dong nhom ket noi chiem cho: cho duoc tra lai, client moi lai duoc phuc vu.
        drop(hogs);
        let started = Instant::now();
        loop {
            let resp = raw(addr, b"GET /salt?user=a HTTP/1.1\r\nHost: t\r\n\r\n");
            if resp.starts_with("HTTP/1.1 200") {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "cho chua duoc tra: {resp}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn paths_are_canonical_and_share_tokens_stay_out_of_logs() {
        assert_eq!(http::redact_for_log("/s/BI-MAT"), "/s/<token>");
        assert_eq!(http::redact_for_log("/shares/BI-MAT"), "/shares/<token>");
        assert_eq!(
            http::redact_for_log("/shares/BI-MAT?x=1"),
            "/shares/<token>"
        );
        for p in [
            "//s/BI-MAT",
            "/s//BI-MAT",
            "/s/BI-MAT/",
            "/./s/BI-MAT",
            "/x/../s/BI-MAT",
            "/S/BI-MAT",
            "/%73/BI-MAT",
            "/s/BI-MAT/x",
            "s/BI-MAT",
            "/khong-co/BI-MAT",
        ] {
            assert!(!http::redact_for_log(p).contains("BI-MAT"), "{p}");
        }
        assert_eq!(http::redact_for_log("/notes/n1"), "/notes/n1");
        assert_eq!(http::redact_for_log("/salt?user=alice"), "/salt");

        if !nv2_ready() {
            return;
        }
        // Duong dan khong o dang chuan bi tu choi, khong doan y (truoc day `//s/x` lot qua).
        let addr = start_addr();
        for p in [
            "//s/abc",
            "/notes/",
            "/s/./abc",
            "/s/x/../abc",
            "//shares/abc",
        ] {
            let resp = raw(
                addr,
                format!("GET {p} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes(),
            );
            assert!(resp.starts_with("HTTP/1.1 400"), "{p}: {resp}");
        }
    }

    #[test]
    fn register_and_login_are_rate_limited_per_ip() {
        if !nv2_ready() {
            return;
        }
        let base = start();
        let salt = B64.encode(b"0123456789abcdef");
        let secret = B64.encode(b"login-secret-alice");
        let login = |s: &str| {
            post(
                &format!("{base}/login"),
                None,
                serde_json::json!({"username": "alice", "login_secret": s}),
            )
        };
        // Dang ky tinh mot luot.
        post(
            &format!("{base}/register"),
            None,
            serde_json::json!({"username": "alice", "kdf_salt": salt, "login_secret": secret}),
        )
        .unwrap();
        // Dang nhap dung khong tinh: client NV5 dang nhap lai truoc moi lenh can khoa.
        for _ in 0..http::AUTH_RATE_LIMIT + 5 {
            assert!(login(&secret).is_ok());
        }
        // Dang nhap sai tinh; yeu cau sai (than rong: 400, khong ton Argon2) cung tinh.
        assert_eq!(login(&B64.encode(b"sai")), Err(401));
        for _ in 2..http::AUTH_RATE_LIMIT {
            assert_eq!(
                post(&format!("{base}/login"), None, serde_json::json!({})),
                Err(400)
            );
        }
        // Du `AUTH_RATE_LIMIT` luot: moi lan thu tiep, ke ca dung mat khau, bi chan het cua so.
        assert_eq!(login(&secret), Err(429));
        assert_eq!(
            post(&format!("{base}/login"), None, serde_json::json!({})),
            Err(429)
        );
        assert_eq!(
            post(&format!("{base}/register"), None, serde_json::json!({})),
            Err(429)
        );
        assert!(get(&format!("{base}/salt?user=alice"), None).is_ok());
    }
}
