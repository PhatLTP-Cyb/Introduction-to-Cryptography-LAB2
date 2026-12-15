//! Chay server: `cargo run --bin server -- 127.0.0.1:8080`
//!
//! Bi mat cua server doc tu bien moi truong, khong dat trong ma nguon:
//! `NOTES_PEPPER` va `NOTES_JWT_SECRET`.

use securenotes::server::{http, Service};

fn main() {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let pepper = std::env::var("NOTES_PEPPER").unwrap_or_default().into_bytes();
    let jwt_secret = std::env::var("NOTES_JWT_SECRET").unwrap_or_default().into_bytes();
    // TODO(NV2): tu choi chay neu thieu hai bien tren (hoac chi cho phep che do dev co canh bao).

    let service = Service::new(pepper, jwt_secret);
    if let Err(e) = http::serve(service, &addr) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
