//! NV2: lop HTTP mong tren `Service`.
//!
//! Server tu doc yeu cau tren `std::net::TcpStream`; dong yeu cau va header do `httparse`
//! (bo phan tich HTTP/1.x cua `hyper`) phan tich. Khong dung `tiny_http` 0.12: khi bo mot yeu
//! cau, thu vien nay cap phat bo dem dung bang `Content-Length` client khai, nen mot header
//! `Content-Length: 100000000000000` lam sap ca server; no cung khong dat thoi gian cho doc,
//! nen mot client cham giu luong xu ly mai mai (review PR #22).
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
//!   NV4 dua vao viec `id` khong co dau `:` (AAD `keywrap:e2e-identity:<user>`), dung noi rong.
//! - `GET /notes/{id}`: chu so huu nhan ca `wrapped_key`; nguoi da nhan phong bi E2E cho ghi chu
//!   nay chi nhan `blob` (`wrapped_key` la chuoi rong) vi khoa cua ho nam trong phong bi.
//! - Ma trang thai: 400 du lieu sai, 401 xac thuc, 404 khong thay, 408 doc yeu cau qua lau,
//!   409 trung, 410 link het han/thu hoi/het luot, 411 thieu `Content-Length`, 413 than qua lon,
//!   429 thu qua nhieu lan, 431 header qua lon, 500 loi noi bo, 501 chua cai, 503 qua tai.
//! - Link da xoa (het han, thu hoi, het luot, ghi chu bi xoa) van tra 410 kem ly do trong
//!   `store::GONE_SHARE_SECS` giay sau khi bi don; sau do moi tra 404.
//! - Server chi nghe `127.0.0.1` neu khong chi dinh khac; chua co HTTPS (xem bao cao muc 6).
//! - Server don link het han moi `PURGE_INTERVAL_SECS` giay, ke ca khi khong co yeu cau nao.
//!
//! Gioi han chong tu choi dich vu:
//! - Moi ket noi chi mot yeu cau (`Connection: close`), xu ly tren luong rieng, toi da
//!   `MAX_CONNECTIONS` ket noi cung luc. `Service` chi bi khoa sau khi doc xong than yeu cau
//!   va duoc nha truoc khi gui tra loi, nen client cham khong chan duoc client khac.
//! - Header toi da 16 KiB; than toi da `MAX_BODY_BYTES`, kiem tra `Content-Length` truoc khi
//!   doc; `Content-Length` lap lai hoac sai -> 400; co `Transfer-Encoding` -> 411.
//! - Doc mot yeu cau toi da `REQUEST_DEADLINE`, moi lan doc cho toi da `READ_IDLE_TIMEOUT`.
//! - `POST /register` va `POST /login`: moi dia chi IP toi da `AUTH_RATE_LIMIT` yeu cau moi
//!   `AUTH_RATE_WINDOW_SECS` giay, qua -> 429. `/register` tra 409 khi ten da co nen van do
//!   duoc ten nao da dang ky; gioi han nay chi lam viec do cham lai.
//! - Duong dan phai o dang chuan (khong co doan rong nhu `//` hay `/` cuoi, khong co `.` hay
//!   `..`), sai -> 400. Ca dinh tuyen, quyet dinh luu tep va ghi log deu dung cung mot ket qua
//!   phan tich. Log khong bao gio ghi duong dan goc: token chia se thay bang `<token>`.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::server::store::StoredNote;
use crate::server::{Service, TOKEN_TTL_SECS};
use crate::{Error, Result, UnixSecs};

/// Than yeu cau toi da: 32 MiB (ghi chu ~24 MiB sau khi ma hoa base64).
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Chu ky don link het han.
pub const PURGE_INTERVAL_SECS: u64 = 30;
/// So yeu cau `/register` + `/login` toi da cua mot dia chi IP trong moi cua so.
pub const AUTH_RATE_LIMIT: u32 = 10;
/// Do dai cua so dem yeu cau dang ky/dang nhap.
pub const AUTH_RATE_WINDOW_SECS: u64 = 60;
/// So ket noi xu ly cung luc toi da; ket noi thu `MAX_CONNECTIONS + 1` nhan 503.
pub const MAX_CONNECTIONS: usize = 256;

/// Do dai toi da ten tep (metadata, server nhin thay duoc).
const MAX_NAME_LEN: usize = 255;
/// Dong yeu cau + header toi da.
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// So header toi da.
const MAX_HEADERS: usize = 32;
/// Mot lan doc cho toi da bay nhieu; client im lang lau hon -> 408.
const READ_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Toan bo yeu cau (header + than) phai doc xong trong thoi gian nay.
const REQUEST_DEADLINE: Duration = Duration::from_secs(60);
/// Gui tra loi cho toi da bay nhieu.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// So dia chi IP toi da bo dem gioi han ghi nho.
const MAX_TRACKED_IPS: usize = 10_000;

/// Chay server tai `addr` (vi du "127.0.0.1:8080"). Chan cho den khi tat.
pub fn serve(service: Service, addr: &str) -> Result<()> {
    let listener = TcpListener::bind(addr)
        .map_err(|e| Error::Invalid(format!("khong mo duoc dia chi {addr}: {e}")))?;
    eprintln!("server dang nghe tai http://{addr}");
    serve_on(service, listener)
}

/// Chay server tren mot `TcpListener` da mo san. Test dung ham nay voi cong `:0`
/// (he dieu hanh tu chon cong trong) roi doc cong that bang `listener.local_addr()`.
pub fn serve_on(service: Service, listener: TcpListener) -> Result<()> {
    let shared = Arc::new(Shared {
        service: Mutex::new(service),
        limiter: Mutex::new(RateLimiter::default()),
        active: AtomicUsize::new(0),
    });

    let purger = Arc::clone(&shared);
    thread::Builder::new()
        .name("don-link".into())
        .spawn(move || loop {
            purge(&purger, now_secs());
            thread::sleep(Duration::from_secs(PURGE_INTERVAL_SECS));
        })
        .map_err(|e| Error::Invalid(format!("khong tao duoc luong don link: {e}")))?;

    for conn in listener.incoming() {
        let stream = match conn {
            Ok(s) => s,
            Err(e) => {
                // Vi du het so ket noi he dieu hanh cho phep: cho mot chut roi nhan tiep.
                eprintln!("loi nhan ket noi: {e}");
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if shared.active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            shared.active.fetch_sub(1, Ordering::SeqCst);
            reject_busy(stream);
            continue;
        }
        // `guard` giam bo dem khi luong xong, hoac ngay khi khong tao duoc luong.
        let guard = ActiveGuard(Arc::clone(&shared));
        let spawned = thread::Builder::new().spawn(move || {
            let guard = guard;
            handle_connection(&guard.0, stream);
        });
        if let Err(e) = spawned {
            eprintln!("khong tao duoc luong xu ly: {e}");
        }
    }
    Ok(())
}

/// Trang thai dung chung giua cac luong.
struct Shared {
    service: Mutex<Service>,
    limiter: Mutex<RateLimiter>,
    active: AtomicUsize,
}

struct ActiveGuard(Arc<Shared>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Khoa mutex; neu mot luong truoc do panic khi dang giu khoa thi van lay du lieu ra dung tiep,
/// khong de mot loi lam chet moi yeu cau sau.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now_secs() -> UnixSecs {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn purge(shared: &Shared, now: UnixSecs) {
    lock(&shared.limiter).prune(now);
    let mut service = lock(&shared.service);
    match service.store.purge_expired(now) {
        Ok(0) => {}
        Ok(n) => {
            eprintln!("da don {n} ban ghi link");
            if let Err(e) = service.store.save_or_rollback() {
                eprintln!("loi luu du lieu sau khi don link: {e}");
            }
        }
        Err(e) => eprintln!("loi don link het han: {e}"),
    }
}

/// Dem yeu cau dang ky/dang nhap theo dia chi IP, cua so co dinh.
#[derive(Default)]
struct RateLimiter {
    /// IP -> (dau cua so, so yeu cau trong cua so).
    hits: HashMap<IpAddr, (UnixSecs, u32)>,
}

impl RateLimiter {
    fn allow(&mut self, ip: IpAddr, now: UnixSecs) -> bool {
        if self.hits.len() >= MAX_TRACKED_IPS && !self.hits.contains_key(&ip) {
            self.prune(now);
            if self.hits.len() >= MAX_TRACKED_IPS {
                // Bang day vi qua nhieu dia chi la: tu choi thay vi de bang lon mai.
                return false;
            }
        }
        let entry = self.hits.entry(ip).or_insert((now, 0));
        if now >= entry.0.saturating_add(AUTH_RATE_WINDOW_SECS) {
            *entry = (now, 0);
        }
        if entry.1 >= AUTH_RATE_LIMIT {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn prune(&mut self, now: UnixSecs) {
        self.hits
            .retain(|_, (start, _)| now < start.saturating_add(AUTH_RATE_WINDOW_SECS));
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

/// Mot yeu cau da doc xong.
struct HttpRequest {
    method: String,
    /// Phan truoc dau `?`, chua giai ma `%`.
    path: String,
    /// Phan sau dau `?` (co the rong).
    query: String,
    authorization: Option<String>,
    body: Vec<u8>,
}

fn handle_connection(shared: &Shared, mut stream: TcpStream) {
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = stream.set_nodelay(true);
    let peer = stream.peer_addr().ok().map(|a| a.ip());

    let (label, result) = match read_request(&mut stream) {
        Ok(req) => {
            let label = format!("{} {}", req.method, redact_for_log(&req.path));
            let result = match path_segments(&req.path) {
                Some(segs) => dispatch(shared, peer, &req, &segs),
                None => Err(bad("duong dan khong hop le")),
            };
            (label, result)
        }
        Err(e) => ("<khong doc duoc yeu cau>".to_string(), Err(e)),
    };

    let (status, body) = match result {
        Ok((status, body)) => (status, body),
        Err(HttpError(status, msg)) => (status, json!({ "error": msg })),
    };
    eprintln!("{label} -> {status}");
    respond(&mut stream, status, &body);
}

/// Dinh tuyen va goi `Service`. Khoa `Service` chi trong ham nay: sau khi da doc xong than
/// yeu cau, truoc khi gui tra loi.
fn dispatch(shared: &Shared, peer: Option<IpAddr>, req: &HttpRequest, segs: &[&str]) -> HttpResult {
    let now = now_secs();
    let method = req.method.as_str();

    if method == "POST" && matches!(segs, ["register"] | ["login"]) {
        if let Some(ip) = peer {
            if !lock(&shared.limiter).allow(ip, now) {
                return Err(HttpError(
                    429,
                    "thu qua nhieu lan, hay doi mot phut roi thu lai".into(),
                ));
            }
        }
    }

    let mut service = lock(&shared.service);
    let result = route(&mut service, req, segs, now);

    // Luu xuong tep sau moi yeu cau co the da sua du lieu; mo link (`/s/...`) tang so luot xem.
    // Dung cung `segs` voi dinh tuyen nen khong co duong dan nao lot qua.
    let mutating = method != "GET" || segs.first() == Some(&"s");
    match result {
        Ok(ok) if mutating => match service.store.save_or_rollback() {
            Ok(()) => Ok(ok),
            Err(e) => {
                eprintln!("loi luu du lieu (da hoan tac thay doi): {e}");
                Err(HttpError(500, "server khong luu duoc du lieu".into()))
            }
        },
        other => other,
    }
}

/// Tach duong dan thanh cac doan. Tra ve `None` neu khong o dang chuan: khong bat dau bang `/`,
/// co doan rong (`//`, `/` cuoi) hoac doan `.`, `..`. Khong giai ma `%`, nen `/%73/x` khong
/// bao gio khop `/s/x`.
fn path_segments(path: &str) -> Option<Vec<&str>> {
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let segs: Vec<&str> = rest.split('/').collect();
    if segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return None;
    }
    Some(segs)
}

/// Duong dan de ghi log: bo phan sau `?`, thay token chia se bang `<token>`. Duong dan sai
/// dang hoac khong khop duong dan nao cua API thi khong ghi noi dung, vi co the chua token
/// (vi du client go nham `/S/<token>`). Cong khai de test kiem tra duoc.
pub fn redact_for_log(target: &str) -> String {
    let path = target.split('?').next().unwrap_or("");
    match path_segments(path).as_deref() {
        None => "<duong dan khong hop le>".into(),
        Some(["s", _]) => "/s/<token>".into(),
        Some(["shares", _]) => "/shares/<token>".into(),
        Some(
            segs @ (["register"]
            | ["salt"]
            | ["login"]
            | ["notes"]
            | ["notes", _]
            | ["notes", _, "share"]
            | ["shares"]
            | ["keys"]
            | ["keys", _]
            | ["envelopes"]),
        ) => format!("/{}", segs.join("/")),
        Some(_) => "<duong dan khac>".into(),
    }
}

fn route(service: &mut Service, req: &HttpRequest, segs: &[&str], now: UnixSecs) -> HttpResult {
    let body = req.body.as_slice();
    match (req.method.as_str(), segs) {
        ("POST", ["register"]) => register(service, body),
        ("GET", ["salt"]) => salt(service, &req.query),
        ("POST", ["login"]) => login(service, body, now),

        ("POST", ["notes"]) => {
            let user = auth(service, req, now)?;
            put_note(service, &user, body)
        }
        ("GET", ["notes"]) => {
            let user = auth(service, req, now)?;
            list_notes(service, &user)
        }
        ("GET", ["notes", id]) => {
            let user = auth(service, req, now)?;
            get_note(service, &user, id)
        }
        ("DELETE", ["notes", id]) => {
            let user = auth(service, req, now)?;
            service.store.delete_note(&user, id)?;
            Ok((200, json!({})))
        }
        ("GET", ["shares"]) => {
            let user = auth(service, req, now)?;
            list_shares(service, &user)
        }

        // ----- NV3: link tam thoi -----
        // TODO(NV3): POST /notes/{id}/share: kiem tra chu so huu, `share::new_share_token`,
        // `service.store.put_share`; tra token (client tu ghep URL, khoa nam sau `#`).
        ("POST", ["notes", _id, "share"]) => {
            auth(service, req, now)?;
            Err(Error::NotImplemented("http: POST /notes/{id}/share (NV3)").into())
        }
        // TODO(NV3): DELETE /shares/{token}: `service.store.remove_share(&user, token)`.
        ("DELETE", ["shares", _token]) => {
            auth(service, req, now)?;
            Err(Error::NotImplemented("http: DELETE /shares/{token} (NV3)").into())
        }
        // TODO(NV3): GET /s/{token}: `get_share_mut` -> `share::check_access(rec, now)` -> tra blob.
        // `get_share_mut` da tra `Expired`/`Revoked`/`ViewLimit` (410) cho link vua bi don.
        ("GET", ["s", _token]) => Err(Error::NotImplemented("http: GET /s/{token} (NV3)").into()),

        // ----- NV4: khoa cong khai va phong bi E2E -----
        // TODO(NV4): dung `store.put_public_key`, `get_public_key`, `put_wrapped_secret_key`,
        // `get_wrapped_secret_key`, `put_envelope`, `list_envelopes`.
        ("PUT", ["keys"])
        | ("GET", ["keys", _])
        | ("POST", ["envelopes"])
        | ("GET", ["envelopes"]) => {
            auth(service, req, now)?;
            Err(Error::NotImplemented("http: /keys, /envelopes (NV4)").into())
        }

        _ => Err(HttpError(404, "khong co duong dan nay".into())),
    }
}

// ----- Doc yeu cau, gui tra loi -----

/// Phan dau yeu cau da phan tich.
struct Head {
    len: usize,
    method: String,
    target: String,
    content_length: usize,
    authorization: Option<String>,
    expect_continue: bool,
}

fn read_request(stream: &mut TcpStream) -> std::result::Result<HttpRequest, HttpError> {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = vec![0u8; 64 * 1024];

    let head = loop {
        let parsed = {
            let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut req = httparse::Request::new(&mut headers);
            match req.parse(&buf) {
                Ok(httparse::Status::Complete(len)) => Some(parse_head(&req, len)?),
                Ok(httparse::Status::Partial) => None,
                Err(httparse::Error::TooManyHeaders) => {
                    return Err(HttpError(431, "qua nhieu header".into()))
                }
                Err(_) => return Err(bad("yeu cau HTTP sai dinh dang")),
            }
        };
        if let Some(head) = parsed {
            break head;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(HttpError(431, "header qua lon".into()));
        }
        let want = (MAX_HEADER_BYTES + 1 - buf.len()).min(chunk.len());
        let n = read_some(stream, &mut chunk[..want], deadline)?;
        buf.extend_from_slice(&chunk[..n]);
    };

    let (path, query) = match head.target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (head.target.clone(), String::new()),
    };
    if !path.starts_with('/') {
        return Err(bad("duong dan phai bat dau bang /"));
    }

    // Phan da doc thua sau header la dau than yeu cau. Do dai da kiem tra <= MAX_BODY_BYTES.
    let mut body = buf.split_off(head.len);
    body.truncate(head.content_length);
    if head.expect_continue && body.len() < head.content_length {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    while body.len() < head.content_length {
        let want = (head.content_length - body.len()).min(chunk.len());
        let n = read_some(stream, &mut chunk[..want], deadline)?;
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(HttpRequest {
        method: head.method,
        path,
        query,
        authorization: head.authorization,
        body,
    })
}

fn parse_head(req: &httparse::Request, len: usize) -> std::result::Result<Head, HttpError> {
    let mut content_length: Option<usize> = None;
    let mut authorization: Option<String> = None;
    let mut expect_continue = false;
    for h in req.headers.iter() {
        let value = std::str::from_utf8(h.value).map(str::trim);
        if h.name.eq_ignore_ascii_case("Content-Length") {
            // Hai `Content-Length` (du giong nhau) la dau hieu tan cong chen yeu cau: tu choi.
            if content_length.is_some() {
                return Err(bad("Content-Length lap lai"));
            }
            let v = value
                .ok()
                .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| bad("Content-Length sai"))?;
            // So qua lon so voi u64 cung coi la qua lon; khong bao gio cap phat theo so nay.
            let n = v.parse::<u64>().unwrap_or(u64::MAX);
            if n > MAX_BODY_BYTES as u64 {
                return Err(HttpError(413, "than yeu cau qua lon".into()));
            }
            content_length = Some(n as usize);
        } else if h.name.eq_ignore_ascii_case("Transfer-Encoding") {
            return Err(HttpError(
                411,
                "khong ho tro Transfer-Encoding, hay gui Content-Length".into(),
            ));
        } else if h.name.eq_ignore_ascii_case("Authorization") {
            if authorization.is_some() {
                return Err(bad("Authorization lap lai"));
            }
            authorization = value.ok().map(str::to_string);
        } else if h.name.eq_ignore_ascii_case("Expect") {
            match value {
                Ok(v) if v.eq_ignore_ascii_case("100-continue") => expect_continue = true,
                _ => return Err(HttpError(417, "chi ho tro Expect: 100-continue".into())),
            }
        }
    }
    Ok(Head {
        len,
        method: req.method.unwrap_or_default().to_string(),
        target: req.path.unwrap_or_default().to_string(),
        content_length: content_length.unwrap_or(0),
        authorization,
        expect_continue,
    })
}

/// Doc it nhat 1 byte, khong qua `READ_IDLE_TIMEOUT` moi lan va khong qua `deadline`.
fn read_some(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> std::result::Result<usize, HttpError> {
    let timeout = || HttpError(408, "doc yeu cau qua lau".into());
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(timeout)?;
        stream
            .set_read_timeout(Some(left.min(READ_IDLE_TIMEOUT)))
            .map_err(|_| bad("loi ket noi"))?;
        match stream.read(buf) {
            Ok(0) => return Err(bad("ket noi dong khi chua gui het yeu cau")),
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            // Windows bao `TimedOut`, Linux/macOS bao `WouldBlock`.
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(timeout())
            }
            Err(_) => return Err(bad("loi doc ket noi")),
        }
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        413 => "Content Too Large",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "",
    }
}

fn response_bytes(status: u16, body: &Value) -> Vec<u8> {
    let body = body.to_string();
    let mut out = format!(
        "HTTP/1.1 {status} {}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        reason(status),
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

fn respond(stream: &mut TcpStream, status: u16, body: &Value) {
    let _ = stream.write_all(&response_bytes(status, body));
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
    // Doc bo phan client con dang gui (toi da 64 KiB, 1 giay): dong ket noi khi con du lieu chua
    // doc lam he dieu hanh gui RST, client co the mat luon tra loi (vi du 413).
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let mut sink = [0u8; 4096];
    let mut drained = 0;
    while drained < 64 * 1024 {
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
}

/// Qua tai: tra 503 ngay tren luong nhan ket noi, khong cho client.
fn reject_busy(stream: TcpStream) {
    if stream.set_nonblocking(true).is_ok() {
        let body = json!({ "error": "server dang qua tai, thu lai sau" });
        let _ = (&stream).write_all(&response_bytes(503, &body));
    }
    eprintln!("<qua tai> -> 503");
}

// ----- Xu ly tung duong dan -----

/// Lay ten nguoi dung tu header `Authorization: Bearer <token>`.
fn auth(
    service: &Service,
    req: &HttpRequest,
    now: UnixSecs,
) -> std::result::Result<String, HttpError> {
    let token = req
        .authorization
        .as_deref()
        .and_then(|v| v.strip_prefix("Bearer "))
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
