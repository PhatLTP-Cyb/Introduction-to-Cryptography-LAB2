//! Dung chung cho cac tep test. Them vao dau tep test: `mod test_util;`
//!
//! Quy uoc: ham chua cai -> test in `CHUA CAI: <ten ham>` roi bo qua (khong do).
//! Dat `NOTES_STRICT=1` de bien "chua cai" thanh loi, dung o buoc kiem tra truoc khi nop:
//!
//! ```text
//! cargo test -- --nocapture            xem tung dong CHUA CAI
//! NOTES_STRICT=1 cargo test            (PowerShell: $env:NOTES_STRICT=1; cargo test)
//! ```
#![allow(dead_code)]

use securenotes::Error;

/// `true` neu `r` la "chua cai": test goi ham nay phai `return` ngay.
pub fn skip<T>(r: &Result<T, Error>, what: &str) -> bool {
    if let Err(Error::NotImplemented(f)) = r {
        println!("CHUA CAI: {f}  (test: {what})");
        if std::env::var("NOTES_STRICT").is_ok() {
            panic!("CHUA CAI: {f}");
        }
        return true;
    }
    false
}

/// Boc mot bieu thuc tra `Result`: ham chua cai thi `return` khoi test.
#[macro_export]
macro_rules! need {
    ($e:expr, $what:expr) => {{
        let r = $e;
        if test_util::skip(&r, $what) {
            return;
        }
        r.expect($what)
    }};
}
