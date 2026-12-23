//! NV2: kho luu tru cua server.
//!
//! Bang trong bo nho, ghi ra mot tep JSON (neu mo bang `Store::open`); khong can
//! co so du lieu. Server chi luu: nguoi dung (salt, hash), blob ma hoa, khoa da boc,
//! ban ghi chia se, khoa cong khai va phong bi E2E. Khong co ban ro hay khoa ghi chu
//! nao trong kho, nen mo tep du lieu ra cung khong doc duoc ghi chu.
//!
//! Tep du lieu ghi theo kieu "ghi tep tam, `sync_all`, roi doi ten", de server tat hoac
//! mat dien giua chung khong lam hong tep cu. Luu loi thi `save_or_rollback` doc lai tep cu,
//! nen du lieu trong bo nho luon khop voi tep.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::share::ShareRecord;
use crate::{Error, Result, UnixSecs};

/// Phien ban dinh dang tep du lieu; tang len khi doi cau truc khong tuong thich.
/// (Truong moi co `#[serde(default)]` thi khong can tang.)
const DATA_VERSION: u32 = 1;

/// Link da bi don (het han, thu hoi, het luot, ghi chu bi xoa) van duoc nho ly do trong
/// bay nhieu giay, de nguoi mo link nhan 410 kem ly do thay vi 404. Chi nho token va ly do,
/// khong nho ghi chu hay khoa nao.
pub const GONE_SHARE_SECS: u64 = 24 * 60 * 60;
/// Khoa bi mat X25519 da boc (NV4) dai 61 byte; chan gia tri qua lon.
const MAX_WRAPPED_SECRET_KEY_LEN: usize = 1024;

#[derive(Default)]
pub struct Store {
    users: HashMap<String, UserRecord>,
    notes: HashMap<String, StoredNote>,
    shares: HashMap<String, ShareRecord>,
    /// Khoa cong khai X25519 lau dai cua tung nguoi dung (NV4).
    public_keys: HashMap<String, Vec<u8>>,
    /// Khoa bi mat X25519 lau dai cua tung nguoi dung, da boc bang `master_key` cua chinh ho
    /// (NV4, `keywrap::wrap_key` voi `note_id = "e2e-identity:<user>"`). Server khong mo duoc.
    wrapped_secret_keys: HashMap<String, Vec<u8>>,
    /// Phong bi E2E: khoa ghi chu da boc bang khoa phien, gui cho nguoi khac (NV4).
    envelopes: Vec<Envelope>,
    /// Link da bi don: token -> ly do (xem `GONE_SHARE_SECS`).
    gone_shares: HashMap<String, GoneShare>,
    /// Tep du lieu; `None` la chi giu trong bo nho (dung cho test).
    path: Option<PathBuf>,
}

/// Mot nguoi dung nhu server nhin thay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub username: String,
    /// Salt de client dan xuat `login_secret` va `master_key` (client tu sinh).
    pub kdf_salt: Vec<u8>,
    /// Chuoi PHC Argon2id cua `login_secret` (co pepper, xem `auth::password`).
    pub password_hash: String,
}

/// Mot ghi chu nhu server nhin thay: toan bo la du lieu ma hoa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredNote {
    pub id: String,
    pub owner: String,
    pub name: String,
    /// `aead::encrypt` cua noi dung tep.
    pub blob: Vec<u8>,
    /// `keywrap::wrap_key` cua khoa ghi chu, boc bang master_key cua chu so huu.
    pub wrapped_key: Vec<u8>,
}

/// Phong bi E2E (NV4): nguoi gui boc khoa ghi chu bang khoa phien X25519 + HKDF.
/// Server chi chuyen tiep, khong co khoa bi mat nao de mo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub id: String,
    pub note_id: String,
    pub sender: String,
    pub recipient: String,
    /// Khoa cong khai tam thoi cua nguoi gui.
    pub ephemeral_public: Vec<u8>,
    /// Khoa ghi chu da boc bang khoa phien.
    pub wrapped_key: Vec<u8>,
}

/// Vi sao mot link khong con dung duoc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GoneReason {
    Expired,
    Revoked,
    ViewLimit,
}

impl GoneReason {
    fn error(self) -> Error {
        match self {
            GoneReason::Expired => Error::Expired,
            GoneReason::Revoked => Error::Revoked,
            GoneReason::ViewLimit => Error::ViewLimit,
        }
    }

    fn name(self) -> &'static str {
        match self {
            GoneReason::Expired => "expired",
            GoneReason::Revoked => "revoked",
            GoneReason::ViewLimit => "view_limit",
        }
    }

    fn from_name(s: &str) -> Result<GoneReason> {
        match s {
            "expired" => Ok(GoneReason::Expired),
            "revoked" => Ok(GoneReason::Revoked),
            "view_limit" => Ok(GoneReason::ViewLimit),
            _ => Err(Error::Invalid(format!("tep du lieu: ly do link sai: {s}"))),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct GoneShare {
    reason: GoneReason,
    /// Luc bi don. `None`: bi xoa boi `remove_share`/`delete_note` (khong co `now`);
    /// lan `purge_expired` ke tiep se dien.
    since: Option<UnixSecs>,
}

impl Store {
    /// Mo kho gan voi tep `path`: doc tep neu co, neu chua co thi bat dau rong.
    /// Moi lan `save` se ghi lai toan bo vao tep nay.
    pub fn open(path: impl AsRef<Path>) -> Result<Store> {
        let path = path.as_ref().to_path_buf();
        let mut store = if path.exists() {
            let text = fs::read_to_string(&path)
                .map_err(|e| Error::Invalid(format!("khong doc duoc {}: {e}", path.display())))?;
            let file: DataFile = serde_json::from_str(&text).map_err(|e| {
                Error::Invalid(format!("tep du lieu hong ({}): {e}", path.display()))
            })?;
            file.into_store()?
        } else {
            Store::default()
        };
        store.path = Some(path);
        Ok(store)
    }

    /// Ghi toan bo kho ra tep (neu kho mo bang `open`). Kho chi trong bo nho thi khong lam gi.
    /// Ghi ra tep tam, `sync_all` cho du lieu xuong dia, roi moi doi ten de thay tep cu.
    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let text = serde_json::to_string_pretty(&DataFile::from_store(self))
            .map_err(|e| Error::Invalid(format!("khong ghi duoc JSON: {e}")))?;
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let write_tmp = || -> std::io::Result<()> {
            let mut f = File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()
        };
        write_tmp()
            .map_err(|e| Error::Invalid(format!("khong ghi duoc {}: {e}", tmp.display())))?;
        fs::rename(&tmp, path)
            .map_err(|e| Error::Invalid(format!("khong ghi duoc {}: {e}", path.display())))?;
        Ok(())
    }

    /// `save`; neu loi thi doc lai tep (trang thai da luu lan cuoi) de bo thay doi chua luu,
    /// roi tra loi cua `save`. Server goi ham nay sau moi yeu cau sua du lieu, nen client nhan
    /// loi thi thay doi cung khong con trong bo nho (vi du dang ky lai khong bi 409).
    pub fn save_or_rollback(&mut self) -> Result<()> {
        let err = match self.save() {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        if let Some(path) = self.path.clone() {
            match Store::open(&path) {
                Ok(saved) => *self = saved,
                Err(e) => return Err(Error::Invalid(format!("{err}; khong hoan tac duoc: {e}"))),
            }
        }
        Err(err)
    }

    // ----- Nguoi dung -----

    /// Them nguoi dung moi. Ten da ton tai -> `Error::Conflict`.
    pub fn put_user(&mut self, user: UserRecord) -> Result<()> {
        if self.users.contains_key(&user.username) {
            return Err(Error::Conflict);
        }
        self.users.insert(user.username.clone(), user);
        Ok(())
    }

    pub fn get_user(&self, username: &str) -> Result<&UserRecord> {
        self.users.get(username).ok_or(Error::NotFound)
    }

    // ----- Ghi chu -----

    /// Them ghi chu. `id` do client sinh (client can `id` truoc khi ma hoa vi `id` nam trong AAD).
    /// Trung `id` -> `Error::Conflict` (khong ghi de ghi chu cua nguoi khac).
    pub fn put_note(&mut self, note: StoredNote) -> Result<()> {
        if note.id.is_empty() || note.owner.is_empty() {
            return Err(Error::Invalid("ghi chu thieu id hoac chu so huu".into()));
        }
        if self.notes.contains_key(&note.id) {
            return Err(Error::Conflict);
        }
        self.notes.insert(note.id.clone(), note);
        Ok(())
    }

    pub fn get_note(&self, id: &str) -> Result<StoredNote> {
        self.notes.get(id).cloned().ok_or(Error::NotFound)
    }

    /// Ghi chu cua `owner`, sap theo `id` cho ket qua on dinh.
    pub fn list_notes(&self, owner: &str) -> Result<Vec<StoredNote>> {
        let mut out: Vec<StoredNote> = self
            .notes
            .values()
            .filter(|n| n.owner == owner)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// Xoa ghi chu va moi link chia se cua no (ca phong bi E2E tro toi no).
    /// Ghi chu khong ton tai hoac cua nguoi khac deu bao `NotFound`, khong lo ghi chu nao co that.
    pub fn delete_note(&mut self, owner: &str, id: &str) -> Result<()> {
        match self.notes.get(id) {
            Some(n) if n.owner == owner => {}
            _ => return Err(Error::NotFound),
        }
        self.notes.remove(id);
        let tokens: Vec<String> = self
            .shares
            .values()
            .filter(|s| s.note_id == id)
            .map(|s| s.token.clone())
            .collect();
        for token in tokens {
            self.shares.remove(&token);
            self.mark_gone(token, GoneReason::Revoked, None);
        }
        self.envelopes.retain(|e| e.note_id != id);
        Ok(())
    }

    // ----- Chia se (link tam thoi) -----

    /// Them ban ghi chia se. Ghi chu phai ton tai va thuoc `rec.owner`; trung token -> `Conflict`.
    pub fn put_share(&mut self, rec: ShareRecord) -> Result<()> {
        if rec.token.is_empty() {
            return Err(Error::Invalid("token chia se rong".into()));
        }
        match self.notes.get(&rec.note_id) {
            Some(n) if n.owner == rec.owner => {}
            _ => return Err(Error::NotFound),
        }
        // Token cua link da bi don cung khong dung lai, de link cu khong song lai.
        if self.shares.contains_key(&rec.token) || self.gone_shares.contains_key(&rec.token) {
            return Err(Error::Conflict);
        }
        self.shares.insert(rec.token.clone(), rec);
        Ok(())
    }

    /// Lay ban ghi de `share::check_access` cap nhat so luot. Nho `save` sau khi sua.
    /// Link vua bi don (trong `GONE_SHARE_SECS`) tra `Expired`, `Revoked` hoac `ViewLimit`
    /// (HTTP 410) thay vi `NotFound`.
    pub fn get_share_mut(&mut self, token: &str) -> Result<&mut ShareRecord> {
        if let Some(g) = self.gone_shares.get(token) {
            return Err(g.reason.error());
        }
        self.shares.get_mut(token).ok_or(Error::NotFound)
    }

    /// Link dang chia se cua `owner`, sap theo han dung.
    pub fn list_shares(&self, owner: &str) -> Result<Vec<ShareRecord>> {
        let mut out: Vec<ShareRecord> = self
            .shares
            .values()
            .filter(|s| s.owner == owner)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.expires_at
                .cmp(&b.expires_at)
                .then_with(|| a.token.cmp(&b.token))
        });
        Ok(out)
    }

    /// Huy chia se: xoa han ban ghi. Token khong ton tai hoac cua nguoi khac -> `NotFound`.
    pub fn remove_share(&mut self, owner: &str, token: &str) -> Result<()> {
        match self.shares.get(token) {
            Some(s) if s.owner == owner => {}
            _ => return Err(Error::NotFound),
        }
        self.shares.remove(token);
        self.mark_gone(token.to_string(), GoneReason::Revoked, None);
        Ok(())
    }

    /// Xoa link khong con dung duoc nua: het han (`now >= expires_at`), da thu hoi,
    /// hoac da het luot; nho ly do them `GONE_SHARE_SECS` giay roi quen han.
    /// Tra ve so ban ghi da xoa hoac da quen (0 nghia la khong co gi thay doi).
    pub fn purge_expired(&mut self, now: UnixSecs) -> Result<usize> {
        let dead: Vec<(String, GoneReason)> = self
            .shares
            .values()
            .filter_map(|s| {
                let reason = if s.revoked {
                    GoneReason::Revoked
                } else if now >= s.expires_at {
                    GoneReason::Expired
                } else if s.max_views.is_some_and(|m| s.views >= m) {
                    GoneReason::ViewLimit
                } else {
                    return None;
                };
                Some((s.token.clone(), reason))
            })
            .collect();
        let mut changed = dead.len();
        for (token, reason) in dead {
            self.shares.remove(&token);
            self.mark_gone(token, reason, Some(now));
        }

        for g in self.gone_shares.values_mut() {
            if g.since.is_none() {
                g.since = Some(now);
                changed += 1;
            }
        }
        let before = self.gone_shares.len();
        self.gone_shares.retain(|_, g| {
            g.since
                .is_none_or(|t| now < t.saturating_add(GONE_SHARE_SECS))
        });
        changed += before - self.gone_shares.len();
        Ok(changed)
    }

    fn mark_gone(&mut self, token: String, reason: GoneReason, since: Option<UnixSecs>) {
        self.gone_shares.insert(token, GoneShare { reason, since });
    }

    // ----- Khoa cong khai va phong bi E2E (NV4 dung) -----

    /// Dat (hoac thay) khoa cong khai lau dai cua `username`.
    pub fn put_public_key(&mut self, username: &str, key: Vec<u8>) -> Result<()> {
        if !self.users.contains_key(username) {
            return Err(Error::NotFound);
        }
        self.public_keys.insert(username.to_string(), key);
        Ok(())
    }

    pub fn get_public_key(&self, username: &str) -> Result<Vec<u8>> {
        self.public_keys
            .get(username)
            .cloned()
            .ok_or(Error::NotFound)
    }

    /// Dat (hoac thay) khoa bi mat X25519 lau dai cua `username`, da boc bang `master_key`
    /// cua chinh ho (NV4). Server chi giu, khong mo duoc. Chi chu tai khoan duoc goi
    /// (lop HTTP kiem tra token truoc).
    pub fn put_wrapped_secret_key(&mut self, username: &str, wrapped: Vec<u8>) -> Result<()> {
        if !self.users.contains_key(username) {
            return Err(Error::NotFound);
        }
        if wrapped.is_empty() || wrapped.len() > MAX_WRAPPED_SECRET_KEY_LEN {
            return Err(Error::Invalid(
                "khoa bi mat da boc rong hoac qua dai".into(),
            ));
        }
        self.wrapped_secret_keys
            .insert(username.to_string(), wrapped);
        Ok(())
    }

    /// Khoa bi mat da boc cua `username`; chi tra cho chinh chu tai khoan.
    pub fn get_wrapped_secret_key(&self, username: &str) -> Result<Vec<u8>> {
        self.wrapped_secret_keys
            .get(username)
            .cloned()
            .ok_or(Error::NotFound)
    }

    /// Them phong bi. Ghi chu phai ton tai va thuoc nguoi gui; nguoi nhan phai ton tai.
    pub fn put_envelope(&mut self, env: Envelope) -> Result<()> {
        match self.notes.get(&env.note_id) {
            Some(n) if n.owner == env.sender => {}
            _ => return Err(Error::NotFound),
        }
        if !self.users.contains_key(&env.recipient) {
            return Err(Error::NotFound);
        }
        if self.envelopes.iter().any(|e| e.id == env.id) {
            return Err(Error::Conflict);
        }
        self.envelopes.push(env);
        Ok(())
    }

    /// Phong bi gui cho `recipient`.
    pub fn list_envelopes(&self, recipient: &str) -> Result<Vec<Envelope>> {
        Ok(self
            .envelopes
            .iter()
            .filter(|e| e.recipient == recipient)
            .cloned()
            .collect())
    }

    /// `true` neu `username` duoc doc blob cua ghi chu `note_id`: la chu so huu,
    /// hoac da nhan phong bi E2E cho ghi chu do.
    pub fn can_read_note(&self, username: &str, note_id: &str) -> bool {
        match self.notes.get(note_id) {
            Some(n) if n.owner == username => true,
            Some(_) => self
                .envelopes
                .iter()
                .any(|e| e.note_id == note_id && e.recipient == username),
            None => false,
        }
    }
}

// ----- Dinh dang tep JSON (byte ghi bang base64) -----

#[derive(Serialize, Deserialize)]
struct DataFile {
    version: u32,
    users: Vec<UserRow>,
    notes: Vec<NoteRow>,
    shares: Vec<ShareRow>,
    public_keys: Vec<PublicKeyRow>,
    envelopes: Vec<EnvelopeRow>,
    #[serde(default)]
    wrapped_secret_keys: Vec<PublicKeyRow>,
    #[serde(default)]
    gone_shares: Vec<GoneRow>,
}

#[derive(Serialize, Deserialize)]
struct UserRow {
    username: String,
    kdf_salt: String,
    password_hash: String,
}

#[derive(Serialize, Deserialize)]
struct NoteRow {
    id: String,
    owner: String,
    name: String,
    blob: String,
    wrapped_key: String,
}

#[derive(Serialize, Deserialize)]
struct ShareRow {
    token: String,
    note_id: String,
    owner: String,
    expires_at: UnixSecs,
    max_views: Option<u32>,
    views: u32,
    revoked: bool,
    #[serde(default)]
    require_auth: bool,
}

#[derive(Serialize, Deserialize)]
struct PublicKeyRow {
    username: String,
    key: String,
}

#[derive(Serialize, Deserialize)]
struct GoneRow {
    token: String,
    reason: String,
    since: Option<UnixSecs>,
}

#[derive(Serialize, Deserialize)]
struct EnvelopeRow {
    id: String,
    note_id: String,
    sender: String,
    recipient: String,
    ephemeral_public: String,
    wrapped_key: String,
}

fn unb64(s: &str) -> Result<Vec<u8>> {
    B64.decode(s)
        .map_err(|e| Error::Invalid(format!("tep du lieu: base64 sai: {e}")))
}

/// Sap xep theo khoa de tep ghi ra on dinh (de so sanh, de doc).
fn sorted<V>(map: &HashMap<String, V>) -> Vec<(&String, &V)> {
    let mut v: Vec<_> = map.iter().collect();
    v.sort_by(|a, b| a.0.cmp(b.0));
    v
}

impl DataFile {
    fn from_store(s: &Store) -> DataFile {
        DataFile {
            version: DATA_VERSION,
            users: sorted(&s.users)
                .into_iter()
                .map(|(_, u)| UserRow {
                    username: u.username.clone(),
                    kdf_salt: B64.encode(&u.kdf_salt),
                    password_hash: u.password_hash.clone(),
                })
                .collect(),
            notes: sorted(&s.notes)
                .into_iter()
                .map(|(_, n)| NoteRow {
                    id: n.id.clone(),
                    owner: n.owner.clone(),
                    name: n.name.clone(),
                    blob: B64.encode(&n.blob),
                    wrapped_key: B64.encode(&n.wrapped_key),
                })
                .collect(),
            shares: sorted(&s.shares)
                .into_iter()
                .map(|(_, r)| ShareRow {
                    token: r.token.clone(),
                    note_id: r.note_id.clone(),
                    owner: r.owner.clone(),
                    expires_at: r.expires_at,
                    max_views: r.max_views,
                    views: r.views,
                    revoked: r.revoked,
                    require_auth: r.require_auth,
                })
                .collect(),
            public_keys: sorted(&s.public_keys)
                .into_iter()
                .map(|(u, k)| PublicKeyRow {
                    username: u.clone(),
                    key: B64.encode(k),
                })
                .collect(),
            envelopes: s
                .envelopes
                .iter()
                .map(|e| EnvelopeRow {
                    id: e.id.clone(),
                    note_id: e.note_id.clone(),
                    sender: e.sender.clone(),
                    recipient: e.recipient.clone(),
                    ephemeral_public: B64.encode(&e.ephemeral_public),
                    wrapped_key: B64.encode(&e.wrapped_key),
                })
                .collect(),
            wrapped_secret_keys: sorted(&s.wrapped_secret_keys)
                .into_iter()
                .map(|(u, k)| PublicKeyRow {
                    username: u.clone(),
                    key: B64.encode(k),
                })
                .collect(),
            gone_shares: sorted(&s.gone_shares)
                .into_iter()
                .map(|(t, g)| GoneRow {
                    token: t.clone(),
                    reason: g.reason.name().to_string(),
                    since: g.since,
                })
                .collect(),
        }
    }

    fn into_store(self) -> Result<Store> {
        if self.version != DATA_VERSION {
            return Err(Error::Invalid(format!(
                "tep du lieu phien ban {} khong ho tro",
                self.version
            )));
        }
        let mut s = Store::default();
        for u in self.users {
            let rec = UserRecord {
                kdf_salt: unb64(&u.kdf_salt)?,
                username: u.username,
                password_hash: u.password_hash,
            };
            s.users.insert(rec.username.clone(), rec);
        }
        for n in self.notes {
            let note = StoredNote {
                blob: unb64(&n.blob)?,
                wrapped_key: unb64(&n.wrapped_key)?,
                id: n.id,
                owner: n.owner,
                name: n.name,
            };
            s.notes.insert(note.id.clone(), note);
        }
        for r in self.shares {
            let rec = ShareRecord {
                token: r.token,
                note_id: r.note_id,
                owner: r.owner,
                expires_at: r.expires_at,
                max_views: r.max_views,
                views: r.views,
                revoked: r.revoked,
                require_auth: r.require_auth,
            };
            s.shares.insert(rec.token.clone(), rec);
        }
        for k in self.public_keys {
            s.public_keys.insert(k.username, unb64(&k.key)?);
        }
        for e in self.envelopes {
            s.envelopes.push(Envelope {
                ephemeral_public: unb64(&e.ephemeral_public)?,
                wrapped_key: unb64(&e.wrapped_key)?,
                id: e.id,
                note_id: e.note_id,
                sender: e.sender,
                recipient: e.recipient,
            });
        }
        for k in self.wrapped_secret_keys {
            s.wrapped_secret_keys.insert(k.username, unb64(&k.key)?);
        }
        for g in self.gone_shares {
            let reason = GoneReason::from_name(&g.reason)?;
            s.gone_shares.insert(
                g.token,
                GoneShare {
                    reason,
                    since: g.since,
                },
            );
        }
        Ok(s)
    }
}
