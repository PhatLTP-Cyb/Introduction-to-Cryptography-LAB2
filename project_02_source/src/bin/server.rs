//! Chay server: `cargo run --bin server -- 127.0.0.1:8080`
//!
//! Bi mat cua server doc tu bien moi truong, khong dat trong ma nguon:
//! `NOTES_PEPPER` (it nhat 16 byte) va `NOTES_JWT_SECRET` (it nhat 32 byte).
//! Tep du lieu: bien `NOTES_DATA`, mac dinh `server-data.json` trong thu muc hien tai.

use std::net::SocketAddr;

use securenotes::server::{http, store::Store, Service};

const MIN_PEPPER_LEN: usize = 16;
const MIN_JWT_SECRET_LEN: usize = 32;

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(1);
}

/// Doc bi mat tu bien moi truong; thieu hoac qua ngan thi dung han, khong chay voi gia tri mac dinh.
fn secret_from_env(name: &str, min_len: usize) -> Vec<u8> {
    match std::env::var(name) {
        Ok(v) if v.len() >= min_len => v.into_bytes(),
        Ok(_) => fail(&format!("{name} phai dai it nhat {min_len} byte")),
        Err(_) => fail(&format!(
            "thieu bien moi truong {name} (xem README, muc \"Chay thu\")"
        )),
    }
}

fn main() {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let pepper = secret_from_env("NOTES_PEPPER", MIN_PEPPER_LEN);
    let jwt_secret = secret_from_env("NOTES_JWT_SECRET", MIN_JWT_SECRET_LEN);
    if pepper == jwt_secret {
        fail("NOTES_PEPPER va NOTES_JWT_SECRET phai khac nhau");
    }

    match addr.parse::<SocketAddr>() {
        Ok(a) if !a.ip().is_loopback() => {
            eprintln!("CANH BAO: server nghe tren {a}, may khac trong mang ket noi duoc; chua co HTTPS nen token di dang ro")
        }
        Ok(_) => {}
        Err(_) => fail(&format!(
            "dia chi khong hop le: {addr} (vi du 127.0.0.1:8080)"
        )),
    }

    let data_path = std::env::var("NOTES_DATA").unwrap_or_else(|_| "server-data.json".to_string());
    let mut service = Service::new(pepper, jwt_secret);
    service.store = Store::open(&data_path).unwrap_or_else(|e| fail(&e.to_string()));
    // Ghi thu ngay luc khoi dong: thu muc khong ghi duoc thi dung han, khong doi den
    // yeu cau dau tien moi bao loi.
    if let Err(e) = service.store.save() {
        fail(&format!("khong ghi duoc tep du lieu {data_path}: {e}"));
    }
    eprintln!("tep du lieu: {data_path}");

    if let Err(e) = http::serve(service, &addr) {
        fail(&e.to_string());
    }
}
