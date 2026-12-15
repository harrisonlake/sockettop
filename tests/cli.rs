//! Runs the real `sockettop` binary and checks what a user or script sees: output, error
//! messages and exit codes, which the README's Stability section promises to keep.

use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixListener;
use std::process::{Command, Output};

fn sockettop(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sockettop"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run sockettop")
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).expect("stdout is UTF-8")
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).expect("stderr is UTF-8")
}

#[test]
fn version_and_help_print_to_stdout_and_succeed() {
    let out = sockettop(&["--version"]);
    assert!(out.status.success());
    assert_eq!(
        stdout(&out),
        format!("sockettop {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(stdout(&sockettop(&["-V"])), stdout(&out));

    let out = sockettop(&["--help"]);
    assert!(out.status.success());
    assert!(stdout(&out).starts_with("usage: sockettop"));
    assert!(stderr(&out).is_empty());
}

#[test]
fn usage_errors_exit_2_with_a_reason() {
    for (args, reason) in [
        (&["--bogus"][..], "unknown argument '--bogus'"),
        (&["--proto", "sctp"], "sctp"),
        (&["-d", "0"], "--delay must be at least"),
        (&["--search"], "--search requires a value"),
        (&["--proto", "udp", "--state", "listen"], "listen"),
    ] {
        let out = sockettop(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(stderr(&out).contains(reason), "{args:?}: {}", stderr(&out));
        assert!(stdout(&out).is_empty(), "{args:?}");
    }
}

#[test]
fn json_lists_our_own_listener_with_us_as_owner() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let out = sockettop(&["--json", "--numeric", "--proto", "tcp", "--state", "listen"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let json = stdout(&out);
    assert!(
        json.starts_with("{\"version\": 1, \"hidden_owners\": "),
        "{json}"
    );
    assert!(json.ends_with("]}\n"));

    let line = json
        .lines()
        .find(|l| l.contains(&format!("\"port\": {port},")))
        .unwrap_or_else(|| panic!("port {port} missing from:\n{json}"));
    assert!(line.contains("\"proto\": \"tcp\""), "{line}");
    assert!(line.contains("\"state\": \"LISTEN\""), "{line}");
    assert!(
        line.contains(&format!("\"pid\": {}", std::process::id())),
        "the test process owns the socket: {line}"
    );
    drop(listener);
}

#[test]
fn once_prints_a_table_with_our_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let out = sockettop(&[
        "--once",
        "-n",
        "--state",
        "listen",
        "--search",
        &port.to_string(),
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let table = stdout(&out);
    let mut lines = table.lines();
    assert!(lines.next().unwrap().starts_with("PROTO"), "{table}");
    assert!(
        table.contains(&format!("127.0.0.1:{port}")) && table.contains("LISTEN"),
        "{table}"
    );
    drop(listener);
}

#[test]
fn a_unix_socket_with_an_odd_path_is_shown_safely() {
    // Any user can create such a socket; it must neither stop sockettop nor reach the terminal
    // as an escape sequence.
    let dir = std::env::temp_dir();
    let mut name = b"sockettop-test-".to_vec();
    name.extend_from_slice(format!("{}-", std::process::id()).as_bytes());
    name.extend_from_slice(b"\xff\x1b[2J.sock");
    let path = dir.join(std::ffi::OsStr::from_bytes(&name));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();

    let out = sockettop(&["--once", "--proto", "unix", "--search", "sockettop-test-"]);
    let _ = std::fs::remove_file(&path);
    drop(listener);
    assert!(out.status.success(), "{}", stderr(&out));
    let table = String::from_utf8_lossy(&out.stdout);
    assert!(table.contains("\\x1b[2J.sock"), "{table}");
    assert!(
        !out.stdout.contains(&0x1b),
        "no raw escape byte in the output"
    );
}
