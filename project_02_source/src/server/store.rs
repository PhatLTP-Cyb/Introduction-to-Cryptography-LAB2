//! NV2: kho luu tru cua server.
//!
//! Goi y: bat dau bang bang trong bo nho + ghi ra tep JSON; khong can co so du lieu.
//! Server chi luu: nguoi dung (salt, hash), blob ma hoa, khoa da boc, ban ghi chia se.
#![allow(unused_variables)] // TODO(NV2): bo dong nay khi cai xong

use crate::share::ShareRecord;
use crate::{not_implemented, Result, UnixSecs};

#[derive(Default)]
pub struct Store {
    // TODO(NV2): them cac bang: users, notes, shares, envelopes (khoa gui cho nguoi khac).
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

impl Store {
    pub fn put_note(&mut self, note: StoredNote) -> Result<()> {
        not_implemented!("Store::put_note");
    }
    pub fn get_note(&self, id: &str) -> Result<StoredNote> {
        not_implemented!("Store::get_note");
    }
    pub fn list_notes(&self, owner: &str) -> Result<Vec<StoredNote>> {
        not_implemented!("Store::list_notes");
    }
    /// Xoa ghi chu va moi link chia se cua no.
    pub fn delete_note(&mut self, owner: &str, id: &str) -> Result<()> {
        not_implemented!("Store::delete_note");
    }

    pub fn put_share(&mut self, rec: ShareRecord) -> Result<()> {
        not_implemented!("Store::put_share");
    }
    pub fn get_share_mut(&mut self, token: &str) -> Result<&mut ShareRecord> {
        not_implemented!("Store::get_share_mut");
    }
    pub fn list_shares(&self, owner: &str) -> Result<Vec<ShareRecord>> {
        not_implemented!("Store::list_shares");
    }
    pub fn remove_share(&mut self, owner: &str, token: &str) -> Result<()> {
        not_implemented!("Store::remove_share");
    }

    /// Xoa link het han (va tuy chon: ca blob khong con link nao). Tra ve so ban ghi da xoa.
    pub fn purge_expired(&mut self, now: UnixSecs) -> Result<usize> {
        not_implemented!("Store::purge_expired");
    }
}
