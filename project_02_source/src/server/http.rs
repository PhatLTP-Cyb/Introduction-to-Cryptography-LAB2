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
//!   `MAX_CONNECTIONS` ket noi cung luc (qua -> 503) va `MAX_CONNECTIONS_PER_IP` ket noi cung
//!   luc tu mot dia chi IP (qua -> 429), nen mot may khong chiem het duoc cho cua may khac.
//!   `Service` chi bi khoa sau khi doc xong than yeu cau va duoc nha truoc khi gui tra loi,
//!   nen client cham khong chan duoc client khac.
//! - Moi ket noi ton tai co gioi han: doc yeu cau toi da `REQUEST_DEADLINE` (moi lan doc cho
//!   toi da `READ_IDLE_TIMEOUT`), gui tra loi toi da `RESPONSE_DEADLINE`, sau do doc bo phan
//!   client con gui toi da `DRAIN_DEADLINE` roi dong. Client gui nho giot tung byte cung khong
//!   giu duoc ket noi lau hon (review PR #22).
//! - Header toi da 16 KiB; than toi da `MAX_BODY_BYTES`, kiem tra `Content-Length` truoc khi
//!   doc; `Content-Length` lap lai hoac sai -> 400; co `Transfer-Encoding` -> 411.
//! - `POST /register` va `POST /login`: trong moi `AUTH_RATE_WINDOW_SECS` giay, moi dia chi IP
//!   toi da `AUTH_RATE_LIMIT` lan dang ky hoac dang nhap that bai, va toi da `AUTH_ATTEMPT_LIMIT`
//!   lan tinh ca dang nhap dung; qua -> 429. Client NV5 dang nhap lai truoc moi lenh can khoa,
//!   nen dang nhap dung chi tinh vao tran rong hon. Argon2 chay trong luc khoa `Service` (de
//!   moi luc chi mot lan Argon2 ton 19 MiB), nen tran nay gioi han mot dia chi chiem khoa.
//!   `/register` tra 409 khi ten da co nen van do duoc ten nao da dang ky; gioi han nay chi
//!   lam viec do cham lai.
//! - Duong dan phai o dang chuan (khong co doan rong nhu `//` hay `/` cuoi, khong co `.` hay
//!   `..`), sai -> 400. Ca dinh tuyen, quyet dinh luu tep va ghi log deu dung cung mot ket qua
//!   phan tich. Log khong bao gio ghi duong dan goc: token chia se thay bang `<token>`.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::server::store::StoredNote;
use crate::server::{Service, TOKEN_TTL_SECS};
use crate::share::{self, ShareRecord};
use crate::{Error, Result, UnixSecs};

/// Than yeu cau toi da: 32 MiB (ghi chu ~24 MiB sau khi ma hoa base64).
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Chu ky don link het han.
pub const PURGE_INTERVAL_SECS: u64 = 30;
/// So lan dang ky + dang nhap that bai toi da cua mot dia chi IP trong moi cua so.
pub const AUTH_RATE_LIMIT: u32 = 10;
/// So lan dang ky + dang nhap toi da (ke ca dang nhap dung) cua mot dia chi IP trong moi cua
/// so. Moi lan deu chay Argon2 trong luc khoa `Service`, nen dang nhap dung cung can tran.
pub const AUTH_ATTEMPT_LIMIT: u32 = 60;
/// Do dai cua so dem yeu cau dang ky/dang nhap.
pub const AUTH_RATE_WINDOW_SECS: u64 = 60;
/// So ket noi xu ly cung luc toi da; ket noi thu `MAX_CONNECTIONS + 1` nhan 503.
pub const MAX_CONNECTIONS: usize = 256;
/// So ket noi cung luc toi da tu mot dia chi IP; ket noi thu `MAX_CONNECTIONS_PER_IP + 1`
/// nhan 429. Can it nhat `MAX_CONNECTIONS / MAX_CONNECTIONS_PER_IP` dia chi moi chiem het cho.
pub const MAX_CONNECTIONS_PER_IP: usize = 16;
/// Sau khi tra loi, doc bo phan client con dang gui toi da bay nhieu thoi gian.
pub const DRAIN_DEADLINE: Duration = Duration::from_secs(2);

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
/// Mot lan gui cho toi da bay nhieu; client khong nhan lau hon -> dong ket noi.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Toan bo tra loi phai gui xong trong thoi gian nay (ghi chu lon nhat ~32 MiB JSON can
/// duong truyen tu ~550 KB/s; server mac dinh chi nghe 127.0.0.1).
const RESPONSE_DEADLINE: Duration = Duration::from_secs(60);
/// Doc bo toi da bay nhieu byte sau khi tra loi.
const DRAIN_MAX_BYTES: usize = 64 * 1024;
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
        conns: Mutex::new(Connections::default()),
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
        // Khong biet dia chi ben kia thi ket noi da hong: bo luon.
        let Ok(peer) = stream.peer_addr().map(|a| a.ip()) else {
            continue;
        };
        if let Err(full) = lock(&shared.conns).admit(peer) {
            reject_busy(stream, full);
            continue;
        }
        // `guard` giam bo dem khi luong xong, hoac ngay khi khong tao duoc luong.
        let guard = ConnGuard {
            shared: Arc::clone(&shared),
            peer,
        };
        let spawned = thread::Builder::new().spawn(move || {
            let guard = guard;
            handle_connection(&guard.shared, guard.peer, stream);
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
    conns: Mutex<Connections>,
}

/// Dem ket noi dang xu ly: tong so va theo tung dia chi IP.
#[derive(Default)]
struct Connections {
    total: usize,
    /// Chi giu IP dang co ket noi, nen bang khong lon qua `MAX_CONNECTIONS` dong.
    per_ip: HashMap<IpAddr, usize>,
}

/// Ly do tu choi mot ket noi moi.
enum Full {
    /// Server da du `MAX_CONNECTIONS` ket noi.
    Server,
    /// Dia chi nay da du `MAX_CONNECTIONS_PER_IP` ket noi.
    Peer,
}

impl Connections {
    fn admit(&mut self, peer: IpAddr) -> std::result::Result<(), Full> {
        let mine = self.per_ip.get(&peer).copied().unwrap_or(0);
        if self.total >= MAX_CONNECTIONS {
            return Err(Full::Server);
        }
        if mine >= MAX_CONNECTIONS_PER_IP {
            return Err(Full::Peer);
        }
        self.total += 1;
        self.per_ip.insert(peer, mine + 1);
        Ok(())
    }

    fn release(&mut self, peer: IpAddr) {
        self.total = self.total.saturating_sub(1);
        if let Some(n) = self.per_ip.get_mut(&peer) {
            *n -= 1;
            if *n == 0 {
                self.per_ip.remove(&peer);
            }
        }
    }
}

/// Tra cho trong `Connections` khi ket noi xong.
struct ConnGuard {
    shared: Arc<Shared>,
    peer: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        lock(&self.shared.conns).release(self.peer);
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

/// Dem yeu cau dang ky/dang nhap theo dia chi IP, cua so co dinh. Moi yeu cau giu truoc mot
/// luot "that bai" va mot luot "lan thu" truoc khi chay Argon2 (`allow`); dang nhap dung thi
/// tra lai luot "that bai" (`refund`), van giu luot "lan thu".
#[derive(Default)]
struct RateLimiter {
    hits: HashMap<IpAddr, Hits>,
}

/// So luot cua mot dia chi IP trong cua so hien tai.
struct Hits {
    /// Dau cua so.
    start: UnixSecs,
    /// Moi lan dang ky/dang nhap, toi da `AUTH_ATTEMPT_LIMIT`.
    attempts: u32,
    /// Lan dang ky va lan dang nhap that bai, toi da `AUTH_RATE_LIMIT`.
    failures: u32,
}

impl Hits {
    fn new(start: UnixSecs) -> Self {
        Hits {
            start,
            attempts: 0,
            failures: 0,
        }
    }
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
        let hits = self.hits.entry(ip).or_insert_with(|| Hits::new(now));
        if now >= hits.start.saturating_add(AUTH_RATE_WINDOW_SECS) {
            *hits = Hits::new(now);
        }
        if hits.attempts >= AUTH_ATTEMPT_LIMIT || hits.failures >= AUTH_RATE_LIMIT {
            return false;
        }
        hits.attempts += 1;
        hits.failures += 1;
        true
    }

    /// Dang nhap dung: tra lai luot "that bai" da giu boi `allow`.
    fn refund(&mut self, ip: IpAddr) {
        if let Some(hits) = self.hits.get_mut(&ip) {
            hits.failures = hits.failures.saturating_sub(1);
        }
    }

    fn prune(&mut self, now: UnixSecs) {
        self.hits
            .retain(|_, h| now < h.start.saturating_add(AUTH_RATE_WINDOW_SECS));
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

fn handle_connection(shared: &Shared, peer: IpAddr, mut stream: TcpStream) {
    // Cho lan gui `100 Continue`; tra loi chinh dat lai thoi gian cho trong `send_all`.
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = stream.set_nodelay(true);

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
fn dispatch(shared: &Shared, peer: IpAddr, req: &HttpRequest, segs: &[&str]) -> HttpResult {
    let now = now_secs();
    let method = req.method.as_str();

    let is_login = method == "POST" && matches!(segs, ["login"]);
    let is_register = method == "POST" && matches!(segs, ["register"]);
    if (is_login || is_register) && !lock(&shared.limiter).allow(peer, now) {
        return Err(HttpError(
            429,
            "thu qua nhieu lan, hay doi mot phut roi thu lai".into(),
        ));
    }

    let result = {
        let mut service = lock(&shared.service);
        let result = route(&mut service, req, segs, now);

        // Luu xuong tep sau moi yeu cau co the da sua du lieu; mo link (`/s/...`) tang so luot
        // xem. Dung cung `segs` voi dinh tuyen nen khong co duong dan nao lot qua.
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
    };

    if is_login && result.is_ok() {
        lock(&shared.limiter).refund(peer);
    }
    result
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
        ("POST", ["notes", id, "share"]) => {
            let user = auth(service, req, now)?;
            create_share(service, &user, id, body, now)
        }
        ("DELETE", ["shares", token]) => {
            let user = auth(service, req, now)?;
            service.store.remove_share(&user, token)?;
            Ok((200, json!({})))
        }
        ("GET", ["s", token]) => open_share(service, req, token, now),

        // ----- NV4: khoa cong khai va phong bi E2E -----
        ("PUT", ["keys"]) => {
            let user = auth(service, req, now)?;
            put_keys(service, &user, body)
        }
        ("GET", ["keys", target]) => {
            let user = auth(service, req, now)?;
            get_keys(service, &user, target)
        }
        ("POST", ["envelopes"]) => {
            let user = auth(service, req, now)?;
            post_envelope(service, &user, body)
        }
        ("GET", ["envelopes"]) => {
            let user = auth(service, req, now)?;
            list_envelopes(service, &user)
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
        let left = remaining(deadline).ok_or_else(timeout)?;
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
    let deadline = Instant::now() + RESPONSE_DEADLINE;
    if send_all(stream, &response_bytes(status, body), deadline).is_err() {
        // Client khong nhan tra loi kip: dong luon.
        return;
    }
    let _ = stream.shutdown(Shutdown::Write);
    // Doc bo phan client con dang gui: dong ket noi khi con du lieu chua doc lam he dieu hanh
    // gui RST, client co the mat luon tra loi (vi du 413). Gioi han ca so byte lan tong thoi
    // gian, de client gui nho giot tung byte khong giu duoc ket noi (review PR #22).
    let end = Instant::now() + DRAIN_DEADLINE;
    let mut sink = [0u8; 4096];
    let mut drained = 0;
    while drained < DRAIN_MAX_BYTES {
        let Some(left) = remaining(end) else { break };
        if stream.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match stream.read(&mut sink) {
            Ok(0) => break,
            Ok(n) => drained += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

/// Thoi gian con lai den `deadline`; `None` neu da het.
fn remaining(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}

/// Gui het `data`: moi lan gui cho toi da `WRITE_TIMEOUT`, ca lan khong qua `deadline`.
/// Client doc cham tung chut mot cung khong giu duoc ket noi qua `deadline`.
fn send_all(stream: &mut TcpStream, mut data: &[u8], deadline: Instant) -> std::io::Result<()> {
    while !data.is_empty() {
        let left = remaining(deadline).ok_or(ErrorKind::TimedOut)?;
        stream.set_write_timeout(Some(left.min(WRITE_TIMEOUT)))?;
        match stream.write(data) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Tu choi ngay tren luong nhan ket noi, khong cho client: 503 khi server da du ket noi,
/// 429 khi dia chi nay da mo du `MAX_CONNECTIONS_PER_IP` ket noi.
fn reject_busy(stream: TcpStream, full: Full) {
    let (status, msg, label) = match full {
        Full::Server => (503, "server dang qua tai, thu lai sau", "<qua tai>"),
        Full::Peer => (
            429,
            "qua nhieu ket noi cung luc tu dia chi nay",
            "<qua nhieu ket noi tu mot IP>",
        ),
    };
    if stream.set_nonblocking(true).is_ok() {
        let _ = (&stream).write_all(&response_bytes(status, &json!({ "error": msg })));
    }
    eprintln!("{label} -> {status}");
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

/// Tran thoi han link: 30 ngay.
pub const MAX_SHARE_TTL_SECS: u64 = 30 * 24 * 60 * 60;

#[derive(Deserialize)]
struct CreateShareReq {
    ttl_secs: u64,
    #[serde(default)]
    max_views: Option<u32>,
    #[serde(default)]
    require_auth: bool,
}

/// `POST /notes/{id}/share`: tao ban ghi chia se. Server khong biet khoa ghi chu; client
/// tu ghep URL (`share::build_url`) nen khoa chi nam sau `#`.
fn create_share(
    service: &mut Service,
    user: &str,
    note_id: &str,
    body: &[u8],
    now: UnixSecs,
) -> HttpResult {
    let r: CreateShareReq = parse(body)?;
    if r.ttl_secs == 0 || r.ttl_secs > MAX_SHARE_TTL_SECS {
        return Err(bad("ttl_secs phai tu 1 den 2592000 (30 ngay)"));
    }
    if r.max_views == Some(0) {
        return Err(bad("max_views phai >= 1"));
    }
    let token = share::new_share_token()?;
    let expires_at = now.saturating_add(r.ttl_secs);
    service.store.put_share(ShareRecord {
        token: token.clone(),
        note_id: note_id.to_string(),
        owner: user.to_string(),
        expires_at,
        max_views: r.max_views,
        views: 0,
        revoked: false,
        require_auth: r.require_auth,
    })?;
    Ok((201, json!({ "token": token, "expires_at": expires_at })))
}

/// `GET /s/{token}`. Thu tu co chu y: (1) xac thuc neu link yeu cau, de nguoi chua dang nhap
/// khong dot duoc luot xem; (2) doc ghi chu, de `views` khong tang khi ghi chu da mat;
/// (3) `check_access` cuoi cung. Chi tra `note_id`, `name`, `blob`: khong khoa, owner, `wrapped_key`.
fn open_share(service: &mut Service, req: &HttpRequest, token: &str, now: UnixSecs) -> HttpResult {
    let (note_id, require_auth) = {
        let rec = service.store.get_share_mut(token)?;
        (rec.note_id.clone(), rec.require_auth)
    };
    if require_auth {
        auth(service, req, now)?;
    }
    let (name, blob) = {
        let n = service.store.get_note(&note_id)?;
        (n.name.clone(), n.blob.clone())
    };
    let rec = service.store.get_share_mut(token)?;
    share::check_access(rec, now)?;
    Ok((
        200,
        json!({ "note_id": note_id, "name": name, "blob": B64.encode(&blob) }),
    ))
}

// ----- NV4: khoa cong khai va phong bi E2E -----

/// Do dai khoa cong khai X25519 (byte).
const PUBLIC_KEY_LEN: usize = 32;
/// Do dai cua mot khoa 32 byte da boc bang `crypto::keywrap::wrap_key` (khoa bi mat tinh
/// X25519 hoac khoa ghi chu trong phong bi): 1B phien ban + 12B nonce + 32B khoa + 16B tag
/// = 61 byte. `crypto::keywrap::WRAPPED_KEY_LEN` la private nen khai bao lai o day.
const WRAPPED_KEY_LEN: usize = 61;
/// So phong bi E2E toi da cho moi cap `(sender, recipient)`.
const MAX_ENVELOPES_PER_PAIR: usize = 32;
/// So phong bi E2E toi da trong hop thu cua mot nguoi nhan.
const MAX_ENVELOPES_PER_RECIPIENT: usize = 256;
/// So byte ngau nhien cho id phong bi E2E (16 byte -> 22 ky tu base64url khong dem).
const ENVELOPE_ID_BYTES: usize = 16;

#[derive(Deserialize)]
struct PutKeysReq {
    public_key: String,
    wrapped_secret_key: String,
}

#[derive(Deserialize)]
struct PostEnvelopeReq {
    note_id: String,
    recipient: String,
    ephemeral_public: String,
    wrapped_key: String,
}

fn decode_fixed_len(
    field: &str,
    encoded: &str,
    expected_len: usize,
) -> std::result::Result<Vec<u8>, HttpError> {
    let bytes = unb64(field, encoded)?;
    if bytes.len() != expected_len {
        return Err(bad(format!(
            "truong `{field}` phai dai dung {expected_len} byte"
        )));
    }
    Ok(bytes)
}

fn put_keys(service: &mut Service, user: &str, body: &[u8]) -> HttpResult {
    let req: PutKeysReq = parse(body)?;
    let public_key = decode_fixed_len("public_key", &req.public_key, PUBLIC_KEY_LEN)?;
    let wrapped_secret_key = decode_fixed_len(
        "wrapped_secret_key",
        &req.wrapped_secret_key,
        WRAPPED_KEY_LEN,
    )?;

    if service.store.get_public_key(user).is_ok()
        || service.store.get_wrapped_secret_key(user).is_ok()
    {
        return Err(Error::Conflict.into());
    }

    service.store.put_public_key(user, public_key)?;
    service
        .store
        .put_wrapped_secret_key(user, wrapped_secret_key)?;
    Ok((201, json!({})))
}

fn get_keys(service: &Service, caller: &str, target: &str) -> HttpResult {
    if !crate::server::valid_username(target) {
        return Err(bad("ten nguoi dung khong hop le"));
    }
    let public_key = service.store.get_public_key(target)?;
    if target == caller {
        let wrapped_secret_key = service.store.get_wrapped_secret_key(target)?;
        return Ok((
            200,
            json!({
                "username": target,
                "public_key": B64.encode(&public_key),
                "wrapped_secret_key": B64.encode(&wrapped_secret_key),
            }),
        ));
    }
    Ok((
        200,
        json!({
            "username": target,
            "public_key": B64.encode(&public_key),
        }),
    ))
}

fn check_envelope_caps(
    service: &Service,
    sender: &str,
    recipient: &str,
) -> std::result::Result<(), HttpError> {
    let existing = service.store.list_envelopes(recipient)?;
    if existing.len() >= MAX_ENVELOPES_PER_RECIPIENT {
        return Err(HttpError(429, "hop thu cua nguoi nhan da day".into()));
    }
    let from_sender = existing.iter().filter(|env| env.sender == sender).count();
    if from_sender >= MAX_ENVELOPES_PER_PAIR {
        return Err(HttpError(
            429,
            "da gui qua nhieu phong bi cho nguoi nay".into(),
        ));
    }
    Ok(())
}

fn generate_envelope_id() -> std::result::Result<String, HttpError> {
    let mut raw = [0u8; ENVELOPE_ID_BYTES];
    getrandom::fill(&mut raw).map_err(|_| HttpError(500, "khong sinh duoc id phong bi".into()))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
}

fn post_envelope(service: &mut Service, sender: &str, body: &[u8]) -> HttpResult {
    let req: PostEnvelopeReq = parse(body)?;
    if !valid_note_id(&req.note_id) {
        return Err(bad(
            "id ghi chu phai dai 1-64 ky tu, chi gom chu, so, '_', '-'",
        ));
    }
    if !crate::server::valid_username(&req.recipient) {
        return Err(bad("ten nguoi nhan khong hop le"));
    }
    if req.recipient == sender {
        return Err(bad("khong the gui phong bi cho chinh minh"));
    }
    let ephemeral_public =
        decode_fixed_len("ephemeral_public", &req.ephemeral_public, PUBLIC_KEY_LEN)?;
    let wrapped_key = decode_fixed_len("wrapped_key", &req.wrapped_key, WRAPPED_KEY_LEN)?;

    check_envelope_caps(service, sender, &req.recipient)?;
    let id = generate_envelope_id()?;

    service.store.put_envelope(crate::server::store::Envelope {
        id: id.clone(),
        note_id: req.note_id,
        sender: sender.to_string(),
        recipient: req.recipient,
        ephemeral_public,
        wrapped_key,
    })?;
    Ok((201, json!({ "id": id })))
}

fn list_envelopes(service: &Service, recipient: &str) -> HttpResult {
    let envelopes: Vec<Value> = service
        .store
        .list_envelopes(recipient)?
        .into_iter()
        .map(|env| {
            json!({
                "id": env.id,
                "note_id": env.note_id,
                "sender": env.sender,
                "ephemeral_public": B64.encode(&env.ephemeral_public),
                "wrapped_key": B64.encode(&env.wrapped_key),
            })
        })
        .collect();
    Ok((200, json!({ "envelopes": envelopes })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Kiem tra truc tiep bo dem (khong qua HTTP, khong ton Argon2); test HTTP o
    /// `project_02_test/auth_test.rs`.
    #[test]
    fn rate_limiter_counts_failures_and_caps_all_attempts() {
        let ip = IpAddr::from([127, 0, 0, 1]);
        let mut rl = RateLimiter::default();
        // Dang nhap dung (`allow` roi `refund`) khong tinh vao gioi han that bai...
        for _ in 0..AUTH_ATTEMPT_LIMIT {
            assert!(rl.allow(ip, 0));
            rl.refund(ip);
        }
        // ...nhung van co tran tong so lan.
        assert!(!rl.allow(ip, 0));
        // Sang cua so moi thi het chan.
        let next = AUTH_RATE_WINDOW_SECS;
        for _ in 0..AUTH_RATE_LIMIT {
            assert!(rl.allow(ip, next));
        }
        // Du `AUTH_RATE_LIMIT` lan that bai: chan ca lan thu tiep theo.
        assert!(!rl.allow(ip, next));
        // Dia chi khac khong bi anh huong.
        assert!(rl.allow(IpAddr::from([127, 0, 0, 2]), next));
    }
}
