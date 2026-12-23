//! NV5: chay chuong trinh `client` that voi server that (cong ngau nhien), nhu nguoi dung go lenh.
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use securenotes::server::{http, Service};

const PASSWORD: &str = "matkhau-cua-test";
const SECRET_TEXT: &str = "noi dung bi mat cua ghi chu";

/// Mot server va mot thu muc tam rieng cho moi test; thu muc bi xoa khi test ket thuc.
struct World {
    server: String,
    dir: PathBuf,
}

impl World {
    fn new(name: &str) -> World {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = format!("http://{}", listener.local_addr().unwrap());
        let service = Service::new(
            b"pepper-cua-test".to_vec(),
            b"jwt-secret-cua-test-du-dai-32-byte!!".to_vec(),
        );
        std::thread::spawn(move || http::serve_on(service, listener));
        let dir = std::env::temp_dir().join(format!("sn_client_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ghichu.txt"), SECRET_TEXT).unwrap();
        World { server, dir }
    }

    /// Chay mot lenh duoi ten `user` (moi nguoi mot tep phien). `Ok(stdout)` hoac `Err(stderr)`.
    fn run(&self, user: &str, stdin: &str, args: &[&str]) -> Result<String, String> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_client"))
            .args(args)
            .current_dir(&self.dir)
            .env("NOTES_SERVER", &self.server)
            .env("NOTES_SESSION", format!("{user}.session"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Lenh khong hoi gi co the thoat truoc khi doc stdin: bo qua loi ghi.
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap().trim().to_string();
        if out.status.success() {
            Ok(text(out.stdout))
        } else {
            Err(text(out.stderr))
        }
    }

    /// Lenh can mat khau.
    fn unlock(&self, user: &str, args: &[&str]) -> Result<String, String> {
        self.run(user, &format!("{PASSWORD}\n"), args)
    }

    fn join(&self, user: &str) {
        let twice = format!("{PASSWORD}\n{PASSWORD}\n");
        self.run(user, &twice, &["register", user]).unwrap();
        self.unlock(user, &["login", user]).unwrap();
    }

    fn upload(&self, user: &str) -> String {
        let out = self.unlock(user, &["upload", "ghichu.txt"]).unwrap();
        out.rsplit("= ").next().unwrap().to_string()
    }

    fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.dir.join(file)).unwrap()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn upload_list_download_delete() {
    let w = World::new("notes");
    w.join("alice");
    let id = w.upload("alice");
    assert!(w.run("alice", "", &["list"]).unwrap().contains(&id));
    w.unlock("alice", &["download", &id, "ra.txt"]).unwrap();
    assert_eq!(w.read("ra.txt"), SECRET_TEXT);
    // Khong ghi de tep dang co; sai mat khau bi tu choi.
    assert!(w.unlock("alice", &["download", &id, "ra.txt"]).is_err());
    assert!(w
        .run("alice", "sai-mat-khau\n", &["download", &id, "ra2.txt"])
        .is_err());
    w.run("alice", "", &["delete", &id]).unwrap();
    assert!(!w.run("alice", "", &["list"]).unwrap().contains(&id));
}

#[test]
fn share_link_opens_until_view_limit_or_revoked() {
    let w = World::new("share");
    w.join("alice");
    let id = w.upload("alice");
    let share = |extra: &[&str]| {
        let args = [&["share", id.as_str(), "--ttl", "60"], extra].concat();
        w.unlock("alice", &args).unwrap()
    };
    let url = share(&["--views", "1"]);
    w.run("khach", "", &["open", &url, "a.txt"]).unwrap();
    assert_eq!(w.read("a.txt"), SECRET_TEXT);
    let err = w.run("khach", "", &["open", &url, "b.txt"]).unwrap_err();
    assert!(err.contains("410"), "{err}");

    let url = share(&[]);
    let token = url.rsplit_once("/s/").unwrap().1.split('#').next().unwrap();
    w.run("alice", "", &["unshare", token]).unwrap();
    let err = w.run("khach", "", &["open", &url, "c.txt"]).unwrap_err();
    assert!(err.contains("410"), "{err}");
}

/// Loi da gap: client gui `require_login` con server doc `require_auth`, nen co nay bi bo qua.
#[test]
fn require_login_blocks_anonymous_reader() {
    let w = World::new("require_login");
    w.join("alice");
    w.join("bob");
    let id = w.upload("alice");
    let args = ["share", &id, "--ttl", "60", "--require-login"];
    let url = w.unlock("alice", &args).unwrap();
    let err = w.run("khach", "", &["open", &url, "a.txt"]).unwrap_err();
    assert!(err.contains("loi xac thuc"), "{err}");
    assert!(!w.dir.join("a.txt").exists());
    w.run("bob", "", &["open", &url, "b.txt"]).unwrap();
    assert_eq!(w.read("b.txt"), SECRET_TEXT);
}

#[test]
fn oversized_file_and_https_are_rejected_with_a_clear_message() {
    let w = World::new("limits");
    let big = std::fs::File::create(w.dir.join("to.bin")).unwrap();
    big.set_len(24 * 1024 * 1024).unwrap();
    // Kiem tra kich thuoc truoc khi can phien hay mat khau.
    let err = w.run("alice", "", &["upload", "to.bin"]).unwrap_err();
    assert!(err.contains("tep qua lon"), "{err}");
    let url = format!("https://127.0.0.1/s/{}#{}", "A".repeat(22), "A".repeat(43));
    let err = w.run("alice", "", &["open", &url, "x.txt"]).unwrap_err();
    assert!(err.contains("HTTPS"), "{err}");
}
