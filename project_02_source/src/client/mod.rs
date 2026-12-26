//! NV5: client dong lenh. Ma hoa/giai ma xay ra o day, truoc khi du lieu roi may nguoi dung.
//!
//! Cac lenh:
//!
//! ```text
//! client register <user>                       dang ky
//! client login <user>                          dang nhap, luu token vao tep phien
//! client upload <tep> [--name <ten>]           ma hoa roi tai len
//! client list                                  liet ke ghi chu va link dang chia se
//! client download <note_id> <tep_dau_ra>       tai ve va giai ma ghi chu cua minh
//! client share <note_id> --ttl <giay> [--views <n>] [--require-login]
//! client open <url> <tep_dau_ra>               mo ghi chu tu link
//! client unshare <token>                       huy chia se
//! client delete <note_id>                      xoa ghi chu
//! client send <note_id> --to <user>            gui E2E cho nguoi dung khac (NV4)
//! client inbox                                 liet ke ghi chu E2E da nhan
//! client inbox <envelope_id> <tep_dau_ra>      giai ma mot ghi chu E2E da nhan
//! ```
//!
//! Moi lenh can `master_key` (upload, download, share, send, inbox <id>) deu hoi lai mat khau;
//! `master_key` chi nam trong bo nho cua lenh do.
//!
//! `login` tao cap khoa X25519 lau dai neu tai khoan chua co, khoa bi mat duoc boc bang
//! `master_key` truoc khi gui len server. `send` in dau van tay khoa cua nguoi nhan va hoi
//! xac nhan truoc khi gui: server co the dua khoa gia (man-in-the-middle).
//!
//! Bien moi truong: `NOTES_SERVER` (mac dinh `http://127.0.0.1:8080`, dung khi
//! register/login), `NOTES_SESSION` (tep phien, mac dinh `client.session`).

use std::io::{IsTerminal, Write};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::crypto::{aead, kdf, keywrap};
use crate::server::http::MAX_BODY_BYTES;
use crate::{e2e, share, Error, Key, Result};

const DEFAULT_SERVER: &str = "http://127.0.0.1:8080";
const DEFAULT_SESSION: &str = "client.session";
const MAX_RESPONSE_BYTES: u64 = 48 * 1024 * 1024;
/// Tep goc lon nhat tai len duoc: base64 lam du lieu dai them 4/3, chua 4 KiB cho phan con lai.
const MAX_FILE_BYTES: u64 = (MAX_BODY_BYTES / 4 * 3 - 4096) as u64;

const USAGE: &str = "cach dung:
  client register <user>
  client login <user>
  client upload <tep> [--name <ten>]
  client list
  client download <note_id> <tep_dau_ra>
  client share <note_id> --ttl <giay> [--views <n>] [--require-login]
  client open <url> <tep_dau_ra>
  client unshare <token>
  client delete <note_id>
  client send <note_id> --to <user>
  client inbox
  client inbox <envelope_id> <tep_dau_ra>";

/// Chay mot lenh; `args` la phan sau ten chuong trinh. Tra ve noi dung de in ra man hinh.
pub fn run(args: &[String]) -> Result<String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["register", user] => register(user),
        ["login", user] => login(user),
        ["upload", path] => upload(path, None),
        ["upload", path, "--name", name] => upload(path, Some(name)),
        ["list"] => list(),
        ["download", id, out] => download(id, out),
        ["share", id, options @ ..] => create_share(id, parse_share_options(options)?),
        ["open", url, out] => open(url, out),
        ["unshare", token] => unshare(token),
        ["delete", id] => delete(id),
        ["send", id, "--to", user] => send(id, user),
        ["inbox"] => inbox(),
        ["inbox", id, out] => receive(id, out),
        _ => Err(Error::Invalid(USAGE.into())),
    }
}

// ----- Cac lenh -----

fn register(user: &str) -> Result<String> {
    check_username(user)?;
    let password = read_password("Mat khau moi: ")?;
    if password.chars().count() < 8 {
        return Err(Error::Invalid("mat khau phai co it nhat 8 ky tu".into()));
    }
    if *password != *read_password("Nhap lai mat khau: ")? {
        return Err(Error::Invalid("hai lan nhap khong giong nhau".into()));
    }
    let salt = kdf::generate_salt()?;
    let (login_secret, _master_key) = derive(&password, &salt)?;
    let body = json!({
        "username": user,
        "kdf_salt": B64.encode(salt),
        "login_secret": B64.encode(*login_secret),
    });
    request(&server_url(), "POST", "/register", None, Some(body))?;
    Ok(format!("da dang ky {user}"))
}

fn login(user: &str) -> Result<String> {
    check_username(user)?;
    let login = authenticate(&server_url(), user)?;
    let (_, public) = identity(&login.session, &login.master_key)?;
    Ok(format!(
        "da dang nhap {user} (phien {} phut)\ndau van tay khoa cua ban: {}",
        login.expires_in / 60,
        e2e::fingerprint(&public)?
    ))
}

fn upload(path: &str, name: Option<&str>) -> Result<String> {
    let unreadable = |e: std::io::Error| Error::Invalid(format!("khong doc duoc {path}: {e}"));
    let size = std::fs::metadata(path).map_err(unreadable)?.len();
    if size > MAX_FILE_BYTES {
        return Err(Error::Invalid(format!(
            "tep qua lon: {size} byte, toi da {MAX_FILE_BYTES} byte"
        )));
    }
    let data = Zeroizing::new(std::fs::read(path).map_err(unreadable)?);
    let name = match name {
        Some(n) => n.to_string(),
        None => std::path::Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::Invalid("ten tep khong hop le".into()))?
            .to_string(),
    };
    let (session, master_key) = unlock()?;
    let mut raw_id = [0u8; 16];
    getrandom::fill(&mut raw_id).map_err(|e| Error::Crypto(format!("khong sinh duoc id: {e}")))?;
    let id = URL_SAFE_NO_PAD.encode(raw_id);
    let note_key = Zeroizing::new(aead::generate_note_key()?);
    let body = json!({
        "id": id,
        "name": name,
        "blob": B64.encode(aead::encrypt(&note_key, &data, id.as_bytes())?),
        "wrapped_key": B64.encode(keywrap::wrap_key(&master_key, &note_key, &id)?),
    });
    session.request("POST", "/notes", Some(body))?;
    Ok(format!("da tai len, note_id = {id}"))
}

fn list() -> Result<String> {
    let session = Session::load()?;
    let notes = session.request("GET", "/notes", None)?;
    let shares = session.request("GET", "/shares", None)?;
    let mut out = String::from("Ghi chu:");
    for n in array(&notes, "notes")? {
        out.push_str(&format!(
            "\n  {}  {} byte  {}",
            printable(text(n, "id")?),
            n["size"],
            printable(text(n, "name")?)
        ));
    }
    out.push_str("\nLink dang chia se:");
    for s in array(&shares, "shares")? {
        out.push_str(&format!(
            "\n  {}  ghi chu {}  het han {}  luot {}/{}",
            printable(text(s, "token")?),
            printable(text(s, "note_id")?),
            s["expires_at"],
            s["views"],
            s["max_views"]
                .as_u64()
                .map_or("khong gioi han".to_string(), |m| m.to_string()),
        ));
    }
    Ok(out)
}

fn download(id: &str, out: &str) -> Result<String> {
    check_id(id)?;
    let (session, master_key) = unlock()?;
    let note = session.request("GET", &format!("/notes/{id}"), None)?;
    let wrapped = bytes(&note, "wrapped_key")?;
    if wrapped.is_empty() {
        return Err(Error::Invalid(
            "ghi chu cua nguoi khac, dung lenh inbox".into(),
        ));
    }
    let note_key = Zeroizing::new(keywrap::unwrap_key(&master_key, &wrapped, id)?);
    let data = Zeroizing::new(aead::decrypt(
        &note_key,
        &bytes(&note, "blob")?,
        id.as_bytes(),
    )?);
    write_new(out, &data)?;
    Ok(format!("da giai ma vao {out}"))
}

#[derive(Debug, PartialEq)]
struct ShareOptions {
    ttl: u64,
    max_views: Option<u32>,
    require_login: bool,
}

fn parse_share_options(mut args: &[&str]) -> Result<ShareOptions> {
    let (mut ttl, mut max_views, mut require_login) = (None, None, false);
    let bad =
        || Error::Invalid("tuy chon share: --ttl <giay> [--views <n>] [--require-login]".into());
    while let Some((flag, rest)) = args.split_first() {
        args = rest;
        match *flag {
            "--require-login" => require_login = true,
            "--ttl" | "--views" => {
                let (value, rest) = args.split_first().ok_or_else(bad)?;
                args = rest;
                let number = value
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(bad)?;
                if *flag == "--ttl" {
                    ttl = Some(u64::from(number));
                } else {
                    max_views = Some(number);
                }
            }
            _ => return Err(bad()),
        }
    }
    Ok(ShareOptions {
        ttl: ttl.ok_or_else(bad)?,
        max_views,
        require_login,
    })
}

// Hop dong voi NV3 (server): POST /notes/{id}/share
// {ttl_secs, max_views, require_auth} -> {token, expires_at}.
fn create_share(id: &str, options: ShareOptions) -> Result<String> {
    check_id(id)?;
    let (session, master_key) = unlock()?;
    let note = session.request("GET", &format!("/notes/{id}"), None)?;
    let note_key = Zeroizing::new(keywrap::unwrap_key(
        &master_key,
        &bytes(&note, "wrapped_key")?,
        id,
    )?);
    let body = json!({
        "ttl_secs": options.ttl,
        "max_views": options.max_views,
        "require_auth": options.require_login,
    });
    let created = session.request("POST", &format!("/notes/{id}/share"), Some(body))?;
    share::build_url(&session.server, text(&created, "token")?, &note_key)
}

// Hop dong voi NV3 (server): GET /s/{token} -> {note_id, name, blob}; 401 neu link can dang nhap.
fn open(url: &str, out: &str) -> Result<String> {
    let (token, key) = share::parse_url(url)?;
    let note_key = Zeroizing::new(key);
    let (server, _) = url
        .rsplit_once("/s/")
        .ok_or_else(|| Error::Invalid("URL sai dang /s/<token>".into()))?;
    // Chi gui token phien cho dung server da dang nhap, khong gui cho server la trong link.
    let bearer = Session::load()
        .ok()
        .filter(|s| s.server == server)
        .map(|s| s.token);
    let note = request(
        server,
        "GET",
        &format!("/s/{token}"),
        bearer.as_deref(),
        None,
    )?;
    let data = Zeroizing::new(aead::decrypt(
        &note_key,
        &bytes(&note, "blob")?,
        text(&note, "note_id")?.as_bytes(),
    )?);
    write_new(out, &data)?;
    Ok(format!("da giai ma vao {out}"))
}

fn unshare(token: &str) -> Result<String> {
    check_id(token)?;
    Session::load()?.request("DELETE", &format!("/shares/{token}"), None)?;
    Ok("da huy chia se".into())
}

fn delete(id: &str) -> Result<String> {
    check_id(id)?;
    Session::load()?.request("DELETE", &format!("/notes/{id}"), None)?;
    Ok(format!("da xoa {id}"))
}

// ----- Chia se dau-cuoi (E2E) -----

/// Cap khoa X25519 lau dai cua nguoi dang nhap; chua co thi tao va gui len server.
/// Khoa cong khai luon tinh lai tu khoa bi mat, khong tin gia tri server tra ve.
fn identity(session: &Session, master_key: &Key) -> Result<(Zeroizing<Key>, e2e::PublicKey)> {
    let user = &session.username;
    match session.request("GET", &format!("/keys/{user}"), None) {
        Ok(keys) => {
            let wrapped = bytes(&keys, "wrapped_secret_key")?;
            let secret = Zeroizing::new(e2e::unwrap_identity_secret(master_key, &wrapped, user)?);
            let public = X25519PublicKey::from(&StaticSecret::from(*secret)).to_bytes();
            if public != key32(&keys, "public_key")? {
                return Err(Error::Crypto(
                    "khoa cong khai tren server khong khop khoa bi mat cua ban".into(),
                ));
            }
            Ok((secret, public))
        }
        Err(Error::NotFound) => {
            let (secret, public) = e2e::generate_keypair()?;
            let secret = Zeroizing::new(secret);
            let body = json!({
                "public_key": B64.encode(public),
                "wrapped_secret_key":
                    B64.encode(e2e::wrap_identity_secret(master_key, &secret, user)?),
            });
            session.request("PUT", "/keys", Some(body))?;
            Ok((secret, public))
        }
        Err(e) => Err(e),
    }
}

fn public_key_of(session: &Session, user: &str) -> Result<e2e::PublicKey> {
    match session.request("GET", &format!("/keys/{user}"), None) {
        Ok(keys) => key32(&keys, "public_key"),
        Err(Error::NotFound) => Err(Error::Invalid(format!(
            "{user} khong ton tai hoac chua dang nhap lan nao nen chua co khoa"
        ))),
        Err(e) => Err(e),
    }
}

fn send(id: &str, to: &str) -> Result<String> {
    check_id(id)?;
    check_username(to)?;
    let (session, master_key) = unlock()?;
    if to == session.username {
        return Err(Error::Invalid("khong the gui cho chinh minh".into()));
    }
    let (my_secret, _) = identity(&session, &master_key)?;
    let recipient = public_key_of(&session, to)?;
    eprintln!(
        "dau van tay khoa cua {to}: {}",
        e2e::fingerprint(&recipient)?
    );
    if !confirm("Da doi chieu voi nguoi nhan qua kenh khac, gui? (c/k): ")? {
        return Err(Error::Invalid("da huy, chua gui gi".into()));
    }

    let note = session.request("GET", &format!("/notes/{id}"), None)?;
    let wrapped = bytes(&note, "wrapped_key")?;
    if wrapped.is_empty() {
        return Err(Error::Invalid("chi chu ghi chu moi gui duoc".into()));
    }
    let note_key = Zeroizing::new(keywrap::unwrap_key(&master_key, &wrapped, id)?);
    // Khoa tam va khoa phien chi song trong ham nay; Zeroizing xoa khi ham ket thuc.
    let (eph_secret, eph_public) = e2e::generate_keypair()?;
    let eph_secret = Zeroizing::new(eph_secret);
    let context = e2e::make_context(id, &session.username, to);
    let session_key = Zeroizing::new(e2e::derive_session_key_auth_send(
        &eph_secret,
        &my_secret,
        &recipient,
        &context,
    )?);
    let body = json!({
        "note_id": id,
        "recipient": to,
        "ephemeral_public": B64.encode(eph_public),
        "wrapped_key": B64.encode(keywrap::wrap_key(&session_key, &note_key, id)?),
    });
    session.request("POST", "/envelopes", Some(body))?;
    Ok(format!("da gui {id} cho {to}"))
}

fn inbox() -> Result<String> {
    let reply = Session::load()?.request("GET", "/envelopes", None)?;
    let mut out = String::from("Ghi chu da nhan:");
    for e in array(&reply, "envelopes")? {
        out.push_str(&format!(
            "\n  {}  tu {}  ghi chu {}",
            printable(text(e, "id")?),
            printable(text(e, "sender")?),
            printable(text(e, "note_id")?)
        ));
    }
    Ok(out)
}

fn receive(envelope_id: &str, out: &str) -> Result<String> {
    check_id(envelope_id)?;
    let (session, master_key) = unlock()?;
    let (my_secret, _) = identity(&session, &master_key)?;
    let reply = session.request("GET", "/envelopes", None)?;
    let envelope = array(&reply, "envelopes")?
        .iter()
        .find(|e| e["id"] == envelope_id)
        .ok_or(Error::NotFound)?;
    // Du lieu tu server di vao duong dan URL nen phai kiem tra lai.
    let (note_id, sender) = (text(envelope, "note_id")?, text(envelope, "sender")?);
    check_id(note_id)?;
    check_username(sender)?;
    let sender_public = public_key_of(&session, sender)?;
    let context = e2e::make_context(note_id, sender, &session.username);
    let session_key = Zeroizing::new(e2e::derive_session_key_auth_recv(
        &my_secret,
        &key32(envelope, "ephemeral_public")?,
        &sender_public,
        &context,
    )?);
    let wrapped = bytes(envelope, "wrapped_key")?;
    let note_key = Zeroizing::new(keywrap::unwrap_key(&session_key, &wrapped, note_id)?);
    let note = session.request("GET", &format!("/notes/{note_id}"), None)?;
    let data = Zeroizing::new(aead::decrypt(
        &note_key,
        &bytes(&note, "blob")?,
        note_id.as_bytes(),
    )?);
    write_new(out, &data)?;
    Ok(format!(
        "da giai ma vao {out}\nnguoi gui: {sender}, dau van tay khoa: {}\n\
         (chi chac chan dung nguoi gui khi da doi chieu dau van tay nay qua kenh khac)",
        e2e::fingerprint(&sender_public)?
    ))
}

// ----- Phien va khoa -----

#[derive(Serialize, Deserialize)]
struct Session {
    server: String,
    username: String,
    token: String,
}

impl Session {
    fn load() -> Result<Session> {
        let need_login = || Error::Auth("chua dang nhap, chay: client login <user>".into());
        let text = std::fs::read_to_string(session_path()).map_err(|_| need_login())?;
        serde_json::from_str(&text).map_err(|_| need_login())
    }

    fn save(&self) -> Result<()> {
        let fail = |e: std::io::Error| Error::Invalid(format!("khong luu duoc tep phien: {e}"));
        let text = serde_json::to_string(self)
            .map_err(|e| Error::Invalid(format!("khong luu duoc tep phien: {e}")))?;
        let mut open = std::fs::OpenOptions::new();
        open.write(true).create(true).truncate(true);
        // Tep phien chua token: tren Unix chi chu so huu duoc doc.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
        let mut file = open.open(session_path()).map_err(fail)?;
        // `mode` chi co tac dung khi tao tep moi; tep cu phai dat lai quyen.
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .map_err(fail)?;
        file.write_all(text.as_bytes()).map_err(fail)
    }

    fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        request(&self.server, method, path, Some(&self.token), body)
    }
}

struct Login {
    session: Session,
    master_key: Zeroizing<Key>,
    expires_in: u64,
}

/// Hoi mat khau, dang nhap (kiem tra mat khau va lam moi token), tra ve master_key.
/// Dang nhap truoc de mat khau go sai khong tao ra ghi chu boc bang khoa sai.
fn authenticate(server: &str, user: &str) -> Result<Login> {
    let password = read_password(&format!("Mat khau cua {user}: "))?;
    let salt = request(server, "GET", &format!("/salt?user={user}"), None, None)?;
    let (login_secret, master_key) = derive(&password, &bytes(&salt, "kdf_salt")?)?;
    let body = json!({ "username": user, "login_secret": B64.encode(*login_secret) });
    let reply = request(server, "POST", "/login", None, Some(body))?;
    let session = Session {
        server: server.to_string(),
        username: user.to_string(),
        token: text(&reply, "token")?.to_string(),
    };
    session.save()?;
    Ok(Login {
        session,
        master_key,
        expires_in: reply["expires_in"]
            .as_u64()
            .ok_or_else(|| missing("expires_in"))?,
    })
}

fn unlock() -> Result<(Session, Zeroizing<Key>)> {
    let session = Session::load()?;
    let login = authenticate(&session.server, &session.username)?;
    Ok((login.session, login.master_key))
}

fn derive(password: &str, salt: &[u8]) -> Result<(Zeroizing<Key>, Zeroizing<Key>)> {
    let (login_secret, master_key) = kdf::derive_login_and_master(password, salt)?;
    Ok((Zeroizing::new(login_secret), Zeroizing::new(master_key)))
}

/// Doc mat khau khong hien ra man hinh; neu stdin khong phai terminal (test, script)
/// thi doc mot dong tu stdin.
fn read_password(prompt: &str) -> Result<Zeroizing<String>> {
    let fail = |e: std::io::Error| Error::Invalid(format!("khong doc duoc mat khau: {e}"));
    let password = if std::io::stdin().is_terminal() {
        Zeroizing::new(rpassword::prompt_password(prompt).map_err(fail)?)
    } else {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line).map_err(fail)?;
        Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string())
    };
    if password.is_empty() {
        return Err(Error::Invalid("mat khau rong".into()));
    }
    Ok(password)
}

/// Chi `c` moi la dong y; het stdin hoac tra loi khac deu la khong.
fn confirm(prompt: &str) -> Result<bool> {
    eprint!("{prompt}");
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| Error::Invalid(format!("khong doc duoc cau tra loi: {e}")))?;
    Ok(line.trim().eq_ignore_ascii_case("c"))
}

// ----- HTTP -----

fn server_url() -> String {
    std::env::var("NOTES_SERVER")
        .unwrap_or_else(|_| DEFAULT_SERVER.to_string())
        .trim_end_matches('/')
        .to_string()
}

fn session_path() -> String {
    std::env::var("NOTES_SESSION").unwrap_or_else(|_| DEFAULT_SESSION.to_string())
}

fn request(
    server: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<Value> {
    if !server.starts_with("http://") {
        return Err(Error::Invalid(format!(
            "dia chi server phai bat dau bang http:// (chua ho tro HTTPS): {}",
            printable(server)
        )));
    }
    let net = |e: ureq::Error| Error::Invalid(format!("khong goi duoc server {server}: {e}"));
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(120)))
        .build()
        .into();
    let mut builder = ureq::http::Request::builder()
        .method(method)
        .uri(format!("{server}{path}"))
        .header("Content-Type", "application/json");
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    let request = builder
        .body(body.map(|b| b.to_string()).unwrap_or_default())
        .map_err(|e| Error::Invalid(format!("yeu cau khong hop le: {e}")))?;
    let mut response = agent.run(request).map_err(net)?;
    let status = response.status().as_u16();
    let reply = response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES)
        .read_to_string()
        .map_err(net)?;
    let value: Value = serde_json::from_str(&reply).unwrap_or(Value::Null);
    if (200..300).contains(&status) {
        return Ok(value);
    }
    let message = printable(value["error"].as_str().unwrap_or("khong co thong bao"));
    Err(match status {
        401 => Error::Auth(message.trim_start_matches("loi xac thuc: ").to_string()),
        404 => Error::NotFound,
        409 => Error::Conflict,
        _ => Error::Invalid(format!("server tra ve {status}: {message}")),
    })
}

// ----- Kiem tra du lieu -----

/// Chuoi tu server duoc bo ky tu dieu khien truoc khi in ra terminal.
fn printable(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn check_username(name: &str) -> Result<()> {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.');
    if !name.is_empty() && name.len() <= 32 && name.bytes().all(allowed) {
        Ok(())
    } else {
        Err(Error::Invalid(
            "ten dang nhap: 1-32 ky tu, chi gom chu, so, '_', '-', '.'".into(),
        ))
    }
}

/// Id ghi chu va token di vao duong dan URL nen chi nhan ky tu base64url.
fn check_id(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "id khong hop le: {}",
            printable(id)
        )))
    }
}

fn missing(field: &str) -> Error {
    Error::Invalid(format!("server tra loi thieu truong `{field}`"))
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value[field].as_str().ok_or_else(|| missing(field))
}

fn array<'a>(value: &'a Value, field: &str) -> Result<&'a Vec<Value>> {
    value[field].as_array().ok_or_else(|| missing(field))
}

fn bytes(value: &Value, field: &str) -> Result<Vec<u8>> {
    B64.decode(text(value, field)?).map_err(|_| missing(field))
}

fn key32(value: &Value, field: &str) -> Result<Key> {
    bytes(value, field)?.try_into().map_err(|_| missing(field))
}

/// Ghi tep moi; khong ghi de tep dang co.
fn write_new(path: &str, data: &[u8]) -> Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut f| f.write_all(data))
        .map_err(|e| Error::Invalid(format!("khong ghi duoc {path}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_options_are_parsed_in_any_order() {
        let got = parse_share_options(&["--require-login", "--views", "2", "--ttl", "60"]);
        let want = ShareOptions {
            ttl: 60,
            max_views: Some(2),
            require_login: true,
        };
        assert_eq!(got, Ok(want));
    }

    #[test]
    fn bad_share_options_and_ids_are_rejected() {
        for args in [
            &[][..],
            &["--ttl"],
            &["--ttl", "0"],
            &["--views", "2"],
            &["--x"],
        ] {
            assert!(parse_share_options(args).is_err(), "{args:?}");
        }
        for id in ["", "..", "a/b", "a?b", "a#b"] {
            assert!(check_id(id).is_err(), "{id}");
        }
    }
}
