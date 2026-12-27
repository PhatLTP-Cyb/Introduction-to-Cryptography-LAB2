//! NV6: test an ninh. Chay client that voi server that (co tep du lieu) roi quet tep du lieu,
//! tep phien va dau ra cua client tim mat khau, noi dung ghi chu va khoa ghi chu.
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use securenotes::server::store::Store;
use securenotes::server::{http, Service};

const PASSWORD: &str = "mat-khau-rat-bi-mat-cua-test";
const SECRET_TEXT: &str = "noi dung bi mat cua ghi chu - khong duoc lo";

struct Run {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn client(dir: &PathBuf, server: &str, user: &str, stdin: &str, args: &[&str]) -> Run {
    let mut child = Command::new(env!("CARGO_BIN_EXE_client"))
        .args(args)
        .current_dir(dir)
        .env("NOTES_SERVER", server)
        .env("NOTES_SESSION", format!("{user}.session"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let out = child.wait_with_output().unwrap();
    Run {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[test]
fn server_data_session_and_client_output_never_contain_secrets() {
    let dir = std::env::temp_dir().join(format!("sn_security_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ghichu.txt"), SECRET_TEXT).unwrap();
    let data = dir.join("server-data.json");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let mut service = Service::new(
        b"pepper-cua-test".to_vec(),
        b"jwt-secret-cua-test-du-dai-32-byte!!".to_vec(),
    );
    service.store = Store::open(&data).unwrap();
    std::thread::spawn(move || http::serve_on(service, listener));

    let twice = format!("{PASSWORD}\n{PASSWORD}\n");
    let once = format!("{PASSWORD}\n");
    let runs = vec![
        client(&dir, &server, "alice", &twice, &["register", "alice"]),
        client(&dir, &server, "alice", &once, &["login", "alice"]),
        client(&dir, &server, "alice", &once, &["upload", "ghichu.txt"]),
    ];
    for r in &runs {
        assert!(r.ok, "lenh that bai: {}", r.stderr);
    }
    let id = runs[2]
        .stdout
        .trim()
        .rsplit("= ")
        .next()
        .unwrap()
        .to_string();
    let share = client(
        &dir,
        &server,
        "alice",
        &once,
        &["share", &id, "--ttl", "60"],
    );
    assert!(share.ok, "{}", share.stderr);
    let url = share.stdout.trim().to_string();
    let (_, key_b64) = url.rsplit_once('#').expect("link phai co khoa sau #");
    assert_eq!(key_b64.len(), 43);

    // Dau ra cua client (ke ca stderr) khong chua mat khau hay noi dung ghi chu.
    for r in runs.iter().chain(std::iter::once(&share)) {
        for text in [&r.stdout, &r.stderr] {
            assert!(!text.contains(PASSWORD), "dau ra client lo mat khau");
            assert!(
                !text.contains(SECRET_TEXT),
                "dau ra client lo noi dung ghi chu"
            );
        }
    }

    // Tep du lieu cua server.
    let server_data = std::fs::read_to_string(&data).unwrap();
    assert!(
        server_data.contains(&id),
        "tep du lieu phai co ghi chu vua tai len"
    );
    let forbidden = [
        ("mat khau", PASSWORD.to_string()),
        ("noi dung ghi chu", SECRET_TEXT.to_string()),
        ("noi dung ghi chu (base64)", B64.encode(SECRET_TEXT)),
        ("khoa ghi chu trong link", key_b64.to_string()),
        ("pepper", "pepper-cua-test".to_string()),
        ("khoa JWT", "jwt-secret-cua-test".to_string()),
    ];
    for (name, value) in &forbidden {
        assert!(
            !server_data.contains(value.as_str()),
            "tep du lieu server lo {name}"
        );
    }

    // Tep phien chi duoc giu phien, khong giu mat khau hay khoa ghi chu.
    let session = std::fs::read_to_string(dir.join("alice.session")).unwrap();
    assert!(!session.contains(PASSWORD), "tep phien lo mat khau");
    assert!(!session.contains(key_b64), "tep phien lo khoa ghi chu");
    assert!(
        !session.contains(SECRET_TEXT),
        "tep phien lo noi dung ghi chu"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
