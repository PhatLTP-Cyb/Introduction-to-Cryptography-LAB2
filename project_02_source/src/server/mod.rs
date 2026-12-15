//! NV2: logic cua server (khong phu thuoc HTTP, de test duoc truc tiep).
//!
//! `Service` la phan "nao" cua server; `http.rs` chi dich yeu cau HTTP thanh
//! cac loi goi vao `Service`. Server chi giu du lieu da ma hoa va metadata.
#![allow(unused_variables)] // TODO(NV2): bo dong nay khi cai xong

pub mod http;
pub mod store;

use crate::{not_implemented, Result, UnixSecs};

#[allow(dead_code)] // TODO(NV2): bo khi pepper va jwt_secret da duoc dung
pub struct Service {
    pub store: store::Store,
    pepper: Vec<u8>,
    jwt_secret: Vec<u8>,
}

impl Service {
    /// `pepper` va `jwt_secret` doc tu bien moi truong luc khoi dong server.
    pub fn new(pepper: Vec<u8>, jwt_secret: Vec<u8>) -> Self {
        Service { store: store::Store::default(), pepper, jwt_secret }
    }

    /// Dang ky. Ten da ton tai -> `Error::Conflict`. Ten/secret rong -> `Error::Invalid`.
    pub fn register(&mut self, username: &str, kdf_salt: &[u8], login_secret: &[u8]) -> Result<()> {
        not_implemented!("Service::register");
    }

    /// Salt de client dan xuat khoa. Voi ten khong ton tai van tra ve salt gia
    /// (co dinh theo ten) de khong lo ten nao da dang ky.
    pub fn kdf_salt(&self, username: &str) -> Result<Vec<u8>> {
        not_implemented!("Service::kdf_salt");
    }

    /// Dang nhap. Sai ten hoac sai mat khau deu bao cung mot loi `Error::Auth`.
    /// Thanh cong tra ve JWT.
    pub fn login(&mut self, username: &str, login_secret: &[u8], now: UnixSecs) -> Result<String> {
        not_implemented!("Service::login");
    }

    /// Kiem tra token, tra ve ten nguoi dung. Dung cho moi API can dang nhap.
    pub fn authenticate(&self, token: &str, now: UnixSecs) -> Result<String> {
        not_implemented!("Service::authenticate");
    }
}
