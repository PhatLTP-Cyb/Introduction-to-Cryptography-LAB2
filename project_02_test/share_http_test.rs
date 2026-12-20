//! NV3 phan 2: kiem thu route chia se qua HTTP va luu/nap co `require_auth`.
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use securenotes::server::http;
use securenotes::server::store::{Store, StoredNote};
use securenotes::server::Service;
use securenotes::share::ShareRecord;
use serde_json::{json, Value};
use std::net::TcpListener;

fn service() -> Service {
    Service::new(
        b"pepper-cua-test".to_vec(),
        b"jwt-secret-cua-test-du-dai-32-byte!!".to_vec(),
    )
}

fn start() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let svc = service();
    std::thread::spawn(move || http::serve_on(svc, listener));
    format!("http://{addr}")
}

fn call(method: &str, url: &str, token: Option<&str>, body: Option<Value>) -> Result<Value, u16> {
    let mut req = ureq::http::Request::builder().method(method).uri(url);
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    if body.is_some() {
        req = req.header("Content-Type", "application/json");
    }
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let request = req.body(payload).unwrap();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = agent.run(request).unwrap();
    let code = resp.status().as_u16();
    if code >= 400 {
        return Err(code);
    }
    Ok(serde_json::from_str(&resp.body_mut().read_to_string().unwrap()).unwrap())
}

fn setup(base: &str) -> String {
    let salt = B64.encode(b"0123456789abcdef");
    let secret = B64.encode(b"login-secret-alice");
    call(
        "POST",
        &format!("{base}/register"),
        None,
        Some(json!({"username": "alice", "kdf_salt": salt, "login_secret": secret})),
    )
    .unwrap();
    let login = call(
        "POST",
        &format!("{base}/login"),
        None,
        Some(json!({"username": "alice", "login_secret": secret})),
    )
    .unwrap();
    let token = login["token"].as_str().unwrap().to_string();
    call(
        "POST",
        &format!("{base}/notes"),
        Some(&token),
        Some(json!({
            "id": "note-1", "name": "ghichu.txt",
            "blob": B64.encode([7u8; 45]), "wrapped_key": B64.encode([9u8; 61])
        })),
    )
    .unwrap();
    token
}

fn make_share(base: &str, token: &str, extra: Value) -> String {
    let mut body = json!({"ttl_secs": 600});
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    let r = call(
        "POST",
        &format!("{base}/notes/note-1/share"),
        Some(token),
        Some(body),
    )
    .unwrap();
    r["token"].as_str().unwrap().to_string()
}

#[test]
fn share_open_returns_only_safe_fields_and_enforces_view_limit() {
    let base = start();
    let token = setup(&base);
    let st = make_share(&base, &token, json!({"max_views": 2}));
    assert_eq!(st.len(), 22);
    let got = call("GET", &format!("{base}/s/{st}"), None, None).unwrap();
    assert_eq!(got["note_id"], "note-1");
    assert_eq!(got["blob"], B64.encode([7u8; 45]));
    let obj = got.as_object().unwrap();
    for k in ["owner", "wrapped_key", "key", "views", "token"] {
        assert!(!obj.contains_key(k), "khong duoc tra truong {k}");
    }
    call("GET", &format!("{base}/s/{st}"), None, None).unwrap();
    assert_eq!(call("GET", &format!("{base}/s/{st}"), None, None), Err(410));
}

#[test]
fn require_auth_blocks_anonymous_without_spending_views() {
    let base = start();
    let token = setup(&base);
    let st = make_share(&base, &token, json!({"max_views": 1, "require_auth": true}));
    for _ in 0..3 {
        assert_eq!(call("GET", &format!("{base}/s/{st}"), None, None), Err(401));
    }
    call("GET", &format!("{base}/s/{st}"), Some(&token), None).unwrap();
    assert_eq!(
        call("GET", &format!("{base}/s/{st}"), Some(&token), None),
        Err(410)
    );
}

#[test]
fn create_validates_input_and_revoke_works() {
    let base = start();
    let token = setup(&base);
    let url = format!("{base}/notes/note-1/share");
    assert_eq!(
        call("POST", &url, None, Some(json!({"ttl_secs": 60}))),
        Err(401)
    );
    assert_eq!(
        call("POST", &url, Some(&token), Some(json!({"ttl_secs": 0}))),
        Err(400)
    );
    assert_eq!(
        call(
            "POST",
            &url,
            Some(&token),
            Some(json!({"ttl_secs": 99_999_999}))
        ),
        Err(400)
    );
    assert_eq!(
        call(
            "POST",
            &url,
            Some(&token),
            Some(json!({"ttl_secs": 60, "max_views": 0}))
        ),
        Err(400)
    );
    assert_eq!(
        call(
            "POST",
            &format!("{base}/notes/khong-co/share"),
            Some(&token),
            Some(json!({"ttl_secs": 60}))
        ),
        Err(404)
    );
    let st = make_share(&base, &token, json!({}));
    call("DELETE", &format!("{base}/shares/{st}"), Some(&token), None).unwrap();
    assert_eq!(call("GET", &format!("{base}/s/{st}"), None, None), Err(410));
}

#[test]
fn require_auth_survives_save_and_reload() {
    let path = std::env::temp_dir().join(format!("sn_share_{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut st = Store::open(&path).unwrap();
    st.put_note(StoredNote {
        id: "n1".into(),
        owner: "alice".into(),
        name: "a".into(),
        blob: vec![1; 40],
        wrapped_key: vec![2; 61],
    })
    .unwrap();
    st.put_share(ShareRecord {
        token: "tokA".into(),
        note_id: "n1".into(),
        owner: "alice".into(),
        expires_at: 4_000_000_000,
        max_views: Some(3),
        views: 1,
        revoked: false,
        require_auth: true,
    })
    .unwrap();
    st.save().unwrap();
    let mut again = Store::open(&path).unwrap();
    let rec = again.get_share_mut("tokA").unwrap();
    assert!(rec.require_auth, "co require_auth mat sau khi nap lai");
    assert_eq!(rec.views, 1);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn end_to_end_encrypt_share_open_decrypt() {
    use securenotes::crypto::aead;
    use securenotes::share;
    let base = start();
    let token = setup(&base);
    let key = aead::generate_note_key().unwrap();
    let plaintext = b"noi dung bi mat cua ghi chu";
    let blob = aead::encrypt(&key, plaintext, b"note-e2e").unwrap();
    call(
        "POST",
        &format!("{base}/notes"),
        Some(&token),
        Some(json!({"id": "note-e2e", "name": "e2e.txt",
            "blob": B64.encode(&blob), "wrapped_key": B64.encode([9u8; 61])})),
    )
    .unwrap();
    let r = call(
        "POST",
        &format!("{base}/notes/note-e2e/share"),
        Some(&token),
        Some(json!({"ttl_secs": 600})),
    )
    .unwrap();
    let st = r["token"].as_str().unwrap();
    let url = share::build_url(&base, st, &key).unwrap();
    // Nguoi nhan: chi co URL.
    let (tok, k) = share::parse_url(&url).unwrap();
    let got = call("GET", &format!("{base}/s/{tok}"), None, None).unwrap();
    let note_id = got["note_id"].as_str().unwrap();
    let blob2 = B64.decode(got["blob"].as_str().unwrap()).unwrap();
    let plain = aead::decrypt(&k, &blob2, note_id.as_bytes()).unwrap();
    assert_eq!(plain, plaintext);
    // AAD sai thi giai ma that bai.
    assert!(aead::decrypt(&k, &blob2, b"note-khac").is_err());
}

#[test]
fn share_edge_cases_over_http() {
    let base = start();
    let token = setup(&base);
    // Nguoi khac khong tao duoc link tren ghi chu cua alice.
    let salt = B64.encode(b"0123456789abcdef");
    let secret = B64.encode(b"login-secret-bob");
    call(
        "POST",
        &format!("{base}/register"),
        None,
        Some(json!({"username": "bob", "kdf_salt": salt, "login_secret": secret})),
    )
    .unwrap();
    let bob = call(
        "POST",
        &format!("{base}/login"),
        None,
        Some(json!({"username": "bob", "login_secret": secret})),
    )
    .unwrap();
    let bob = bob["token"].as_str().unwrap().to_string();
    assert_eq!(
        call(
            "POST",
            &format!("{base}/notes/note-1/share"),
            Some(&bob),
            Some(json!({"ttl_secs": 60}))
        ),
        Err(404)
    );
    // Bob khong huy duoc link cua alice.
    let st = make_share(&base, &token, json!({}));
    assert_eq!(
        call("DELETE", &format!("{base}/shares/{st}"), Some(&bob), None),
        Err(404)
    );
    // Link khong ton tai.
    assert_eq!(
        call("GET", &format!("{base}/s/khongcotoken"), None, None),
        Err(404)
    );
    // Xoa ghi chu thi link chet.
    call(
        "DELETE",
        &format!("{base}/notes/note-1"),
        Some(&token),
        None,
    )
    .unwrap();
    assert_eq!(call("GET", &format!("{base}/s/{st}"), None, None), Err(410));
}

#[test]
fn expired_link_is_gone_over_http() {
    let base = start();
    let token = setup(&base);
    let r = call(
        "POST",
        &format!("{base}/notes/note-1/share"),
        Some(&token),
        Some(json!({"ttl_secs": 1})),
    )
    .unwrap();
    let st = r["token"].as_str().unwrap().to_string();
    std::thread::sleep(std::time::Duration::from_millis(2200));
    assert_eq!(call("GET", &format!("{base}/s/{st}"), None, None), Err(410));
}
