//! NV2: lop HTTP mong tren `Service` (thu vien `tiny_http`).
//!
//! Moi than yeu cau va tra loi la JSON (`Content-Type: application/json`). Du lieu nhi phan
//! (salt, login_secret, blob, khoa da boc, khoa cong khai) ma hoa **base64 chuan co dem**
//! (`base64::engine::general_purpose::STANDARD`). API can dang nhap gui header
//! `Authorization: Bearer <token>`. Loi tra ve `{"error": "<thong bao>"}` kem ma trang thai.
//!
//! | Phuong thuc | Duong dan          | Token | Than yeu cau                                  | Tra loi |
//! |-------------|--------------------|-------|-----------------------------------------------|---------|
//! | POST        | /register          | Khong | `{username, kdf_salt, login_secret}`          | 201 `{}` |
//! | GET         | /salt?user=<ten>   | Khong |                                               | 200 `{kdf_salt}` |
//! | POST        | /login             | Khong | `{username, login_secret}`                    | 200 `{token, expires_in}` |
//! | POST        | /notes             | Co    | `{id, name, blob, wrapped_key}`               | 201 `{id}` |
//! | GET         | /notes             | Co    |                                               | 200 `{notes: [{id, name, size}]}` |
//! | GET         | /notes/{id}        | Co    |                                               | 200 `{id, owner, name, blob, wrapped_key}` |
//! | DELETE      | /notes/{id}        | Co    |                                               | 200 `{}` |
//! | GET         | /shares            | Co    |                                               | 200 `{shares: [{token, note_id, expires_at, max_views, views}]}` |
//! | POST        | /notes/{id}/share  | Co    | NV3 dinh dang                                 | NV3 (dang tra 501) |
//! | DELETE      | /shares/{token}    | Co    |                                               | NV3 (dang tra 501) |
//! | GET         | /s/{token}         | Khong |                                               | NV3 (dang tra 501) |
//! | PUT         | /keys              | Co    | NV4 dinh dang                                 | NV4 (dang tra 501) |
//! | GET         | /keys/{user}       | Co    |                                               | NV4 (dang tra 501) |
//! | POST/GET    | /envelopes         | Co    | NV4 dinh dang                                 | NV4 (dang tra 501) |
//!
//! Ghi chu:
//! - `id` ghi chu do client sinh (client can `id` truoc khi ma hoa vi `id` nam trong AAD):
//!   1-64 ky tu `A-Z a-z 0-9 _ -`, goi y 16 byte ngau nhien ma hoa base64url. Trung `id` -> 409.
//! - `GET /notes/{id}`: chu so huu nhan ca `wrapped_key`; nguoi da nhan phong bi E2E cho ghi chu
//!   nay chi nhan `blob` (`wrapped_key` la chuoi rong) vi khoa cua ho nam trong phong bi.
//! - Ma trang thai: 400 du lieu sai, 401 xac thuc, 404 khong thay, 409 trung, 410 link het han/
//!   thu hoi/het luot, 413 than qua lon, 500 loi noi bo, 501 chua cai.
//! - Server chi nghe `127.0.0.1` neu khong chi dinh khac; chua co HTTPS (xem bao cao muc 6).
//! - Server don link het han moi `PURGE_INTERVAL_SECS` giay, ke ca khi khong co yeu cau nao.

use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Value};
use tiny_http::{Header, Method, Request, Response};

use crate::server::store::StoredNote;
use crate::server::{Service, TOKEN_TTL_SECS};
use crate::{Error, Result, UnixSecs};

/// Than yeu cau toi da: 32 MiB (ghi chu ~24 MiB sau khi ma hoa base64).
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Chu ky don link het han.
pub const PURGE_INTERVAL_SECS: u64 = 30;
/// Do dai toi da ten tep (metadata, server nhin thay duoc).
const MAX_NAME_LEN: usize = 255;

/// Chay server tai `addr` (vi du "127.0.0.1:8080"). Chan cho den khi tat.
pub fn serve(service: Service, addr: &str) -> Result<()> {
    let server = tiny_http::Server::http(addr)
        .map_err(|e| Error::Invalid(format!("khong mo duoc dia chi {addr}: {e}")))?;
    eprintln!("server dang nghe tai http://{addr}");
    serve_on(service, server)
}

/// Chay server tren mot `tiny_http::Server` da mo san. Test dung ham nay voi cong `:0`
/// (he dieu hanh tu chon cong trong) roi doc cong that bang `server.server_addr()`.
pub fn serve_on(mut service: Service, server: tiny_http::Server) -> Result<()> {
    let mut last_purge: UnixSecs = 0;
    loop {
        let now = now_secs();
        if now >= last_purge.saturating_add(PURGE_INTERVAL_SECS) {
            purge(&mut service, now);
            last_purge = now;
        }
        match server.recv_timeout(Duration::from_secs(1)) {
            Ok(Some(req)) => handle(&mut service, req),
            Ok(None) => {}
            Err(e) => return Err(Error::Invalid(format!("loi nhan ket noi: {e}"))),
        }
    }
}

fn now_secs() -> UnixSecs {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn purge(service: &mut Service, now: UnixSecs) {
    match service.store.purge_expired(now) {
        Ok(0) => {}
        Ok(n) => {
            eprintln!("da xoa {n} link het han");
            if let Err(e) = service.store.save() {
                eprintln!("loi luu du lieu: {e}");
            }
        }
        Err(e) => eprintln!("loi don link het han: {e}"),
    }
}

/// Mot loi HTTP: ma trang thai va thong bao.
struct HttpError(u16, String);

impl From<Error> for HttpError {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::Invalid(_) => 400,
            // Server khong giai ma gi; loi ma hoa o day la loi noi bo (vi du Argon2 that bai).
            Error::Crypto(_) => 500,
            Error::Auth(_) => 401,
            Error::NotFound => 404,
            Error::Conflict => 409,
            Error::Expired | Error::Revoked | Error::ViewLimit => 410,
            Error::NotImplemented(_) => 501,
        };
        HttpError(code, e.to_string())
    }
}

type HttpResult = std::result::Result<(u16, Value), HttpError>;

fn bad(msg: impl Into<String>) -> HttpError {
    HttpError(400, msg.into())
}

fn handle(service: &mut Service, mut req: Request) {
    let method = req.method().clone();
    let url = req.url().to_string();
    let (path, query) = match url.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (url.clone(), String::new()),
    };

    let result = match read_body(&mut req) {
        Ok(body) => route(service, &req, &method, &path, &query, &body),
        Err(e) => Err(e),
    };

    // Luu xuong tep sau moi yeu cau co the da sua du lieu.
    let mutating = method != Method::Get || path.starts_with("/s/");
    let result = match result {
        Ok(ok) if mutating => match service.store.save() {
            Ok(()) => Ok(ok),
            Err(e) => {
                eprintln!("loi luu du lieu: {e}");
                Err(HttpError(500, "server khong luu duoc du lieu".into()))
            }
        },
        other => other,
    };

    let (status, body) = match result {
        Ok((status, body)) => (status, body),
        Err(HttpError(status, msg)) => (status, json!({ "error": msg })),
    };
    // Khong ghi token chia se vao log: no la "chia khoa vao cua" cua link.
    let shown = if path.starts_with("/s/") {
        "/s/<token>"
    } else {
        path.as_str()
    };
    eprintln!("{method} {shown} -> {status}");

    let mut resp = Response::from_string(body.to_string()).with_status_code(status);
    for (k, v) in [
        ("Content-Type", "application/json; charset=utf-8"),
        ("Cache-Control", "no-store"),
    ] {
        if let Ok(h) = Header::from_bytes(k.as_bytes(), v.as_bytes()) {
            resp = resp.with_header(h);
        }
    }
    let _ = req.respond(resp);
}

fn read_body(req: &mut Request) -> std::result::Result<Vec<u8>, HttpError> {
    if req.body_length().is_some_and(|n| n > MAX_BODY_BYTES) {
        return Err(HttpError(413, "than yeu cau qua lon".into()));
    }
    let mut body = Vec::new();
    req.as_reader()
        .take(MAX_BODY_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| bad(format!("khong doc duoc than yeu cau: {e}")))?;
    if body.len() > MAX_BODY_BYTES {
        return Err(HttpError(413, "than yeu cau qua lon".into()));
    }
    Ok(body)
}

fn route(
    service: &mut Service,
    req: &Request,
    method: &Method,
    path: &str,
    query: &str,
    body: &[u8],
) -> HttpResult {
    let segs: Vec<&str> = path.trim_matches('/').split('/').collect();
    let now = now_secs();
    match (method, segs.as_slice()) {
        (Method::Post, ["register"]) => register(service, body),
        (Method::Get, ["salt"]) => salt(service, query),
        (Method::Post, ["login"]) => login(service, body, now),

        (Method::Post, ["notes"]) => {
            let user = auth(service, req, now)?;
            put_note(service, &user, body)
        }
        (Method::Get, ["notes"]) => {
            let user = auth(service, req, now)?;
            list_notes(service, &user)
        }
        (Method::Get, ["notes", id]) => {
            let user = auth(service, req, now)?;
            get_note(service, &user, id)
        }
        (Method::Delete, ["notes", id]) => {
            let user = auth(service, req, now)?;
            service.store.delete_note(&user, id)?;
            Ok((200, json!({})))
        }
        (Method::Get, ["shares"]) => {
            let user = auth(service, req, now)?;
            list_shares(service, &user)
        }

        // ----- NV3: link tam thoi -----
        // TODO(NV3): POST /notes/{id}/share: kiem tra chu so huu, `share::new_share_token`,
        // `service.store.put_share`; tra token (client tu ghep URL, khoa nam sau `#`).
        (Method::Post, ["notes", _id, "share"]) => {
            auth(service, req, now)?;
            Err(Error::NotImplemented("http: POST /notes/{id}/share (NV3)").into())
        }
        // TODO(NV3): DELETE /shares/{token}: `service.store.remove_share(&user, token)`.
        (Method::Delete, ["shares", _token]) => {
            auth(service, req, now)?;
            Err(Error::NotImplemented("http: DELETE /shares/{token} (NV3)").into())
        }
        // TODO(NV3): GET /s/{token}: `get_share_mut` -> `share::check_access(rec, now)` -> tra blob.
        (Method::Get, ["s", _token]) => {
            Err(Error::NotImplemented("http: GET /s/{token} (NV3)").into())
        }

        // ----- NV4: khoa cong khai va phong bi E2E -----
        // TODO(NV4): dung `store.put_public_key`, `get_public_key`, `put_envelope`, `list_envelopes`.
        (Method::Put, ["keys"])
        | (Method::Get, ["keys", _])
        | (Method::Post, ["envelopes"])
        | (Method::Get, ["envelopes"]) => {
            auth(service, req, now)?;
            Err(Error::NotImplemented("http: /keys, /envelopes (NV4)").into())
        }

        _ => Err(HttpError(404, "khong co duong dan nay".into())),
    }
}

/// Lay ten nguoi dung tu header `Authorization: Bearer <token>`.
fn auth(service: &Service, req: &Request, now: UnixSecs) -> std::result::Result<String, HttpError> {
    let token = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Authorization"))
        .and_then(|h| h.value.as_str().strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(|| HttpError(401, "thieu token (Authorization: Bearer ...)".into()))?;
    Ok(service.authenticate(token, now)?)
}

fn parse<'a, T: Deserialize<'a>>(body: &'a [u8]) -> std::result::Result<T, HttpError> {
    serde_json::from_slice(body).map_err(|e| bad(format!("JSON sai: {e}")))
}

fn unb64(field: &str, s: &str) -> std::result::Result<Vec<u8>, HttpError> {
    B64.decode(s)
        .map_err(|_| bad(format!("truong `{field}` khong phai base64")))
}

#[derive(Deserialize)]
struct RegisterReq {
    username: String,
    kdf_salt: String,
    login_secret: String,
}

fn register(service: &mut Service, body: &[u8]) -> HttpResult {
    let r: RegisterReq = parse(body)?;
    let salt = unb64("kdf_salt", &r.kdf_salt)?;
    let secret = zeroize::Zeroizing::new(unb64("login_secret", &r.login_secret)?);
    service.register(&r.username, &salt, &secret)?;
    Ok((201, json!({})))
}

fn salt(service: &Service, query: &str) -> HttpResult {
    let user = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("user="))
        .ok_or_else(|| bad("thieu tham so ?user="))?;
    // Ten hop le khong can ma hoa URL; ten khac van nhan salt gia nhu ten chua dang ky.
    Ok((
        200,
        json!({ "kdf_salt": B64.encode(service.kdf_salt(user)?) }),
    ))
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    login_secret: String,
}

fn login(service: &mut Service, body: &[u8], now: UnixSecs) -> HttpResult {
    let r: LoginReq = parse(body)?;
    let secret = zeroize::Zeroizing::new(unb64("login_secret", &r.login_secret)?);
    let token = service.login(&r.username, &secret, now)?;
    Ok((200, json!({ "token": token, "expires_in": TOKEN_TTL_SECS })))
}

#[derive(Deserialize)]
struct PutNoteReq {
    id: String,
    name: String,
    blob: String,
    wrapped_key: String,
}

fn valid_note_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn put_note(service: &mut Service, user: &str, body: &[u8]) -> HttpResult {
    let r: PutNoteReq = parse(body)?;
    if !valid_note_id(&r.id) {
        return Err(bad(
            "id ghi chu phai dai 1-64 ky tu, chi gom chu, so, '_', '-'",
        ));
    }
    if r.name.chars().count() > MAX_NAME_LEN {
        return Err(bad("ten ghi chu qua dai"));
    }
    let note = StoredNote {
        blob: unb64("blob", &r.blob)?,
        wrapped_key: unb64("wrapped_key", &r.wrapped_key)?,
        id: r.id,
        owner: user.to_string(),
        name: r.name,
    };
    if note.blob.is_empty() || note.wrapped_key.is_empty() {
        return Err(bad("blob va wrapped_key khong duoc rong"));
    }
    let id = note.id.clone();
    service.store.put_note(note)?;
    Ok((201, json!({ "id": id })))
}

fn list_notes(service: &Service, user: &str) -> HttpResult {
    let notes: Vec<Value> = service
        .store
        .list_notes(user)?
        .into_iter()
        .map(|n| json!({ "id": n.id, "name": n.name, "size": n.blob.len() }))
        .collect();
    Ok((200, json!({ "notes": notes })))
}

fn get_note(service: &Service, user: &str, id: &str) -> HttpResult {
    // Khong phai chu so huu va khong co phong bi -> 404, khong lo ghi chu co ton tai.
    if !service.store.can_read_note(user, id) {
        return Err(Error::NotFound.into());
    }
    let n = service.store.get_note(id)?;
    let wrapped_key = if n.owner == user {
        B64.encode(&n.wrapped_key)
    } else {
        String::new()
    };
    Ok((
        200,
        json!({ "id": n.id, "owner": n.owner, "name": n.name, "blob": B64.encode(&n.blob), "wrapped_key": wrapped_key }),
    ))
}

fn list_shares(service: &Service, user: &str) -> HttpResult {
    let shares: Vec<Value> = service
        .store
        .list_shares(user)?
        .into_iter()
        .map(|s| {
            json!({
                "token": s.token,
                "note_id": s.note_id,
                "expires_at": s.expires_at,
                "max_views": s.max_views,
                "views": s.views,
            })
        })
        .collect();
    Ok((200, json!({ "shares": shares })))
}
