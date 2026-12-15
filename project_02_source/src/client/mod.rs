//! NV5: client dong lenh. Ma hoa/giai ma xay ra o day, truoc khi du lieu roi may nguoi dung.
//!
//! Cac lenh (de xuat, khop voi `bin/client.rs`):
//!
//! ```text
//! client register <user>                       dang ky
//! client login <user>                          dang nhap, luu token vao tep phien
//! client upload <tep> [--name <ten>]           ma hoa roi tai len
//! client list                                  liet ke ghi chu va link dang chia se
//! client download <note_id> <tep_dau_ra>       tai ve va giai ma ghi chu cua minh
//! client share <note_id> --ttl <giay> [--views <n>]   tao link tam thoi
//! client open <url> <tep_dau_ra>               mo ghi chu tu link
//! client unshare <token>                       huy chia se
//! client delete <note_id>                      xoa ghi chu
//! client send <note_id> --to <user>            gui E2E cho nguoi dung khac (NV4)
//! client inbox                                 nhan ghi chu E2E
//! ```
#![allow(unused_variables)] // TODO(NV5): bo dong nay khi cai xong

use crate::{not_implemented, Result};

/// Chay mot lenh; `args` la phan sau ten chuong trinh. Tra ve noi dung de in ra man hinh.
pub fn run(args: &[String]) -> Result<String> {
    // TODO(NV5): tach lenh con, goi API server bang `ureq`, giu master_key trong bo nho
    // (khong ghi ra dia), xoa bang `zeroize` khi thoat.
    not_implemented!("client::run");
}
