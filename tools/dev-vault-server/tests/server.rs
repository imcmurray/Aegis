//! Black-box tests of the built `aegis-dev-vault-server` binary.

use aegis_common::messages::{VaultRequest, VaultResponse};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_aegis-dev-vault-server");
const WAIT: Duration = Duration::from_secs(60);
const UI_ORIGINS: [&str; 4] = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
];
const ORIGIN: &str = "http://localhost:5173";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "aegis-dev-test-{}-{}-{nanos}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir(&path).unwrap();
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Output = Arc<Mutex<Vec<u8>>>;

fn drain(mut from: impl Read + Send + 'static) -> (Output, thread::JoinHandle<()>) {
    let out: Output = Arc::default();
    let sink = out.clone();
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = from.read(&mut buf) {
            if n == 0 {
                break;
            }
            sink.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });
    (out, handle)
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.lock().unwrap()).into_owned()
}

struct Proc {
    child: Child,
    stdout: Output,
    stderr: Output,
    readers: Vec<thread::JoinHandle<()>>,
}

impl Proc {
    fn spawn(home: &Path, args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .env_remove("AEGIS_DEV_ADDR")
            .env_remove("AEGIS_DEV_PORT")
            .env_remove("AEGIS_DEV_DATA")
            .env_remove("RUST_LOG")
            .env("HOME", home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn server");
        let (stdout, a) = drain(child.stdout.take().unwrap());
        let (stderr, b) = drain(child.stderr.take().unwrap());
        Proc {
            child,
            stdout,
            stderr,
            readers: vec![a, b],
        }
    }

    fn join_output(&mut self) {
        for r in self.readers.drain(..) {
            let _ = r.join();
        }
    }

    /// Wait for the process to end on its own.
    fn exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                self.join_output();
                return status;
            }
            assert!(Instant::now() < deadline, "server did not exit");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.join_output();
    }

    /// The printed UI URL line.
    fn url_line(&self) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            let out = text(&self.stdout);
            if let Some(line) = out
                .split_inclusive('\n')
                .find(|l| l.ends_with('\n') && l.contains("#devToken="))
            {
                return line.trim_end_matches(['\n', '\r']).to_string();
            }
            assert!(Instant::now() < deadline, "no UI URL printed: {out}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn token(&self) -> String {
        let line = self.url_line();
        line.split("#devToken=").nth(1).unwrap().to_string()
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.kill();
    }
}

fn free_port(ip: &str) -> u16 {
    TcpListener::bind(format!("{ip}:0"))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Server {
    // Declared first so the process stops before its directory is removed.
    proc: Proc,
    addr: SocketAddr,
    port: u16,
    tmp: TempDir,
}

/// Start on `bind_ip` with a free port and connect through `connect_ip`.
fn start_on(bind_ip: &str, connect_ip: &str, args: &[&str], env: &[(&str, &str)]) -> Server {
    let tmp = TempDir::new();
    let data = tmp.0.join("data");
    for _ in 0..5 {
        let port = free_port(bind_ip);
        let bind = format!("{bind_ip}:{port}");
        let port_s = port.to_string();
        let mut vars = vec![("AEGIS_DEV_DATA", data.to_str().unwrap())];
        if bind_ip == "127.0.0.1" {
            vars.push(("AEGIS_DEV_PORT", port_s.as_str()));
        } else {
            vars.push(("AEGIS_DEV_ADDR", bind.as_str()));
        }
        vars.extend_from_slice(env);
        let mut proc = Proc::spawn(&tmp.0, args, &vars);
        let addr: SocketAddr = format!("{connect_ip}:{port}").parse().unwrap();
        let deadline = Instant::now() + WAIT;
        loop {
            if proc.child.try_wait().unwrap().is_some() {
                proc.join_output();
                let err = text(&proc.stderr);
                assert!(err.contains("already in use"), "server exited: {err}");
                break;
            }
            if TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok() {
                return Server {
                    proc,
                    addr,
                    port,
                    tmp,
                };
            }
            assert!(Instant::now() < deadline, "server not ready");
            thread::sleep(Duration::from_millis(10));
        }
    }
    panic!("no free port");
}

fn start() -> Server {
    start_on("127.0.0.1", "127.0.0.1", &[], &[])
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn allow_origin(&self) -> Option<&str> {
        self.header("access-control-allow-origin")
    }
}

fn send(addr: SocketAddr, raw: &[u8]) -> Reply {
    let mut s = TcpStream::connect_timeout(&addr, WAIT).expect("connect");
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.set_write_timeout(Some(WAIT)).unwrap();
    s.write_all(raw).expect("write request");
    let mut all = Vec::new();
    // A reset after the response (unread request body) keeps what was read.
    let read = s.read_to_end(&mut all);
    let split = all
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no response head ({read:?})"));
    let head = String::from_utf8_lossy(&all[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|c| c.parse().ok())
        .expect("status line");
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.to_string(), v.trim().to_string()))
        .collect();
    Reply {
        status,
        headers,
        body: all[split + 4..].to_vec(),
    }
}

fn request(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    let mut raw = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if method == "POST" {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("\r\n");
    let mut raw = raw.into_bytes();
    raw.extend_from_slice(body);
    send(addr, &raw)
}

impl Server {
    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn get(&self, path: &str, extra: &[(&str, &str)]) -> Reply {
        let host = self.host();
        let mut headers = vec![("Host", host.as_str())];
        headers.extend_from_slice(extra);
        request(self.addr, "GET", path, &headers, b"")
    }

    fn get_host(&self, host: &str) -> Reply {
        request(self.addr, "GET", "/health", &[("Host", host)], b"")
    }

    fn post(&self, extra: &[(&str, &str)], body: &[u8]) -> Reply {
        let host = self.host();
        let mut headers = vec![("Host", host.as_str()), ("Content-Type", "application/cbor")];
        headers.extend_from_slice(extra);
        request(self.addr, "POST", "/v1/vault", &headers, body)
    }
}

fn status_request() -> Vec<u8> {
    VaultRequest::Status.to_cbor().unwrap()
}

fn assert_status_response(reply: &Reply) {
    assert_eq!(reply.status, 200);
    let decoded = VaultResponse::from_cbor(&reply.body).expect("cbor response");
    assert!(
        matches!(decoded, VaultResponse::Status { .. }),
        "expected a status response"
    );
}

fn assert_refused(reply: &Reply, what: &str) {
    assert_eq!(reply.status, 403, "{what}");
    assert_eq!(reply.allow_origin(), None, "{what}");
    assert!(
        reply
            .header("content-type")
            .is_some_and(|t| t.starts_with("text/plain")),
        "{what}"
    );
}

// 1, 2, 3, 4, 5 and the Host and Origin edge cases.

#[test]
fn health_with_valid_host_and_no_origin_is_ok() {
    let s = start();
    let r = s.get("/health", &[]);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"ok");
}

#[test]
fn host_must_name_this_server() {
    let s = start();
    let p = s.port;
    for good in [
        format!("localhost:{p}"),
        format!("LocalHost:{p}"),
        format!("127.0.0.1:{p}"),
        format!("[::1]:{p}"),
    ] {
        assert_eq!(s.get_host(&good).status, 200, "{good}");
    }
    for bad in [
        format!("example.com:{p}"),
        format!("127.0.0.1.example.com:{p}"),
        format!("example.localhost:{p}"),
        format!("localhost.:{p}"),
        format!("localhost:{}", p.wrapping_add(1)),
        format!("localhost:{p}0"),
        format!("0.0.0.0:{p}"),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        String::new(),
    ] {
        assert_refused(&s.get_host(&bad), &bad);
    }
    assert_refused(
        &send(s.addr, b"GET /health HTTP/1.0\r\nConnection: close\r\n\r\n"),
        "no Host",
    );
    let host = s.host();
    let repeated = request(s.addr, "GET", "/health", &[("Host", &host), ("Host", &host)], b"");
    assert_eq!(repeated.status, 403, "repeated Host");
    let mut raw = b"GET /health HTTP/1.1\r\nConnection: close\r\nHost: localhost\xe9:".to_vec();
    raw.extend_from_slice(format!("{p}\r\n\r\n").as_bytes());
    assert_eq!(send(s.addr, &raw).status, 403, "non-ASCII Host");
}

#[test]
fn ui_origins_are_accepted_and_echoed() {
    let s = start();
    for origin in UI_ORIGINS {
        let r = s.get("/health", &[("Origin", origin)]);
        assert_eq!(r.status, 200, "{origin}");
        assert_eq!(r.allow_origin(), Some(origin));
        assert_eq!(r.header("access-control-allow-credentials"), None);
    }
}

#[test]
fn other_origins_are_refused() {
    let s = start();
    for origin in [
        "http://example.com",
        "null",
        "https://localhost:5173",
        "http://localhost:5174",
        "http://localhost:5173.example.com",
        "http://localhost",
        "http://localhost:5173/",
        "HTTP://LOCALHOST:5173",
        "http://[::1]:5173",
        "",
    ] {
        assert_refused(&s.get("/health", &[("Origin", origin)]), origin);
        assert_refused(&s.get("/", &[("Origin", origin)]), origin);
    }
    let twice = s.get("/health", &[("Origin", ORIGIN), ("Origin", ORIGIN)]);
    assert_refused(&twice, "repeated Origin");
}

#[test]
fn every_path_checks_host_and_origin() {
    let s = start();
    assert_eq!(s.get("/nope", &[]).status, 404);
    assert_refused(&s.get("/nope", &[("Origin", "http://example.com")]), "unknown path");
    for path in ["/", "/health", "/nope", "/v1/vault"] {
        let r = request(s.addr, "GET", path, &[("Host", "example.com")], b"");
        assert_refused(&r, path);
    }
}

fn preflight(s: &Server, host: &str, origin: &str) -> Reply {
    request(
        s.addr,
        "OPTIONS",
        "/v1/vault",
        &[
            ("Host", host),
            ("Origin", origin),
            ("Access-Control-Request-Method", "POST"),
            ("Access-Control-Request-Headers", "content-type,x-aegis-dev-token"),
        ],
        b"",
    )
}

#[test]
fn preflight_needs_no_token_and_allows_the_headers() {
    let s = start();
    for origin in UI_ORIGINS {
        let r = preflight(&s, &s.host(), origin);
        assert!((200..300).contains(&r.status), "{origin}: {}", r.status);
        assert_eq!(r.allow_origin(), Some(origin));
        let allowed = r.header("access-control-allow-headers").unwrap().to_lowercase();
        assert!(allowed.contains("content-type"), "{allowed}");
        assert!(allowed.contains("x-aegis-dev-token"), "{allowed}");
        let methods = r.header("access-control-allow-methods").unwrap();
        for m in ["GET", "POST", "OPTIONS"] {
            assert!(methods.contains(m), "{methods}");
        }
        assert_eq!(r.header("access-control-allow-credentials"), None);
    }
    assert_refused(&preflight(&s, &s.host(), "http://example.com"), "bad origin");
    assert_refused(&preflight(&s, "example.com", ORIGIN), "bad host");
}

// 6, 7, 8, 9 and the token edge cases.

#[test]
fn vault_requests_need_the_token() {
    let s = start();
    let body = status_request();
    let token = s.proc.token();
    let flip = |i: usize| {
        let mut t = token.clone().into_bytes();
        t[i] = if t[i] == b'0' { b'1' } else { b'0' };
        String::from_utf8(t).unwrap()
    };
    let wrong = [
        "0".repeat(64),
        flip(0),
        flip(63),
        token.to_uppercase().replace(char::is_numeric, "0"),
        token[..63].to_string(),
        format!("{token}0"),
        String::new(),
    ];

    let none = s.post(&[("Origin", ORIGIN)], &body);
    assert_eq!(none.status, 401);
    assert_eq!(none.allow_origin(), Some(ORIGIN));
    assert!(none.header("content-type").unwrap().starts_with("text/plain"));
    assert_eq!(s.post(&[], &body).status, 401);

    for bad in &wrong {
        let r = s.post(&[("Origin", ORIGIN), ("X-Aegis-Dev-Token", bad)], &body);
        assert_eq!(r.status, 401, "wrong token {bad:?}");
        assert_eq!(r.allow_origin(), Some(ORIGIN));
        assert!(!String::from_utf8_lossy(&r.body).contains(&token));
    }

    let twice = s.post(
        &[("X-Aegis-Dev-Token", &token), ("X-Aegis-Dev-Token", &token)],
        &body,
    );
    assert_eq!(twice.status, 401, "repeated token header");
}

#[test]
fn printed_token_is_accepted() {
    let s = start();
    let token = s.proc.token();
    let body = status_request();
    let with_origin = s.post(&[("Origin", ORIGIN), ("X-Aegis-Dev-Token", &token)], &body);
    assert_status_response(&with_origin);
    assert_eq!(with_origin.allow_origin(), Some(ORIGIN));
    assert_status_response(&s.post(&[("x-aegis-dev-token", &token)], &body));
}

#[test]
fn token_does_not_override_host_or_origin() {
    let s = start();
    let token = s.proc.token();
    let body = status_request();
    let r = s.post(
        &[("Origin", "http://example.com"), ("X-Aegis-Dev-Token", &token)],
        &body,
    );
    assert_refused(&r, "origin");
    let r = request(
        s.addr,
        "POST",
        "/v1/vault",
        &[("Host", "example.com"), ("X-Aegis-Dev-Token", &token)],
        &body,
    );
    assert_refused(&r, "host");
}

#[test]
fn token_is_checked_before_the_body() {
    let s = start();
    let token = s.proc.token();
    let junk = b"\xff\x00not cbor";
    let r = s.post(&[("X-Aegis-Dev-Token", &token)], junk);
    assert_eq!(r.status, 400);
    assert!(VaultResponse::from_cbor(&r.body).is_ok(), "CBOR error body");
    assert_eq!(s.post(&[], junk).status, 401);

    // The announced body is never sent; the answer arrives all the same.
    let raw = format!(
        "POST /v1/vault HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: 100000\r\n\r\n",
        s.host()
    );
    assert_eq!(send(s.addr, raw.as_bytes()).status, 401);
}

// 10, 11.

#[test]
fn token_is_new_each_start_and_shown_only_in_the_printed_url() {
    let mut a = start_on("127.0.0.1", "127.0.0.1", &[], &[("RUST_LOG", "trace")]);
    let b = start_on("127.0.0.1", "127.0.0.1", &[], &[("RUST_LOG", "off")]);
    let ta = a.proc.token();
    let tb = b.proc.token();
    for t in [&ta, &tb] {
        assert_eq!(t.len(), 64, "{t}");
        assert!(t.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')), "{t}");
    }
    assert_ne!(ta, tb);

    let index = a.get("/", &[]);
    assert_eq!(index.status, 200);
    assert!(!String::from_utf8_lossy(&index.body).contains(&ta));
    let body = status_request();
    assert_status_response(&a.post(&[("X-Aegis-Dev-Token", &ta)], &body));
    assert_eq!(a.post(&[("X-Aegis-Dev-Token", &tb)], &body).status, 401);
    for (k, v) in &index.headers {
        assert!(!v.contains(&ta), "{k}");
    }

    a.proc.kill();
    let logs = text(&a.proc.stdout) + &text(&a.proc.stderr);
    assert_eq!(logs.matches(&ta).count(), 1, "token shown once");

    let mut pending = vec![a.tmp.0.clone()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                assert!(
                    !bytes.windows(ta.len()).any(|w| w == ta.as_bytes()),
                    "token on disk in {}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn printed_url_names_a_non_default_server() {
    let s = start();
    let line = s.proc.url_line();
    let token = s.proc.token();
    let url = format!(
        "http://localhost:5173/?mode=dev&devUrl=http://127.0.0.1:{}#devToken={token}",
        s.port
    );
    assert!(line.ends_with(&url), "{line}");
}

#[test]
fn port_zero_uses_the_bound_port() {
    let tmp = TempDir::new();
    let data = tmp.0.join("data");
    let proc = Proc::spawn(
        &tmp.0,
        &[],
        &[
            ("AEGIS_DEV_PORT", "0"),
            ("AEGIS_DEV_DATA", data.to_str().unwrap()),
        ],
    );
    let line = proc.url_line();
    let port: u16 = line
        .split("devUrl=http://127.0.0.1:")
        .nth(1)
        .and_then(|rest| rest.split('#').next())
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no port in {line}"));
    assert_ne!(port, 0);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let host = format!("localhost:{port}");
    let r = request(addr, "GET", "/health", &[("Host", &host)], b"");
    assert_eq!(r.status, 200);
}

#[test]
fn ipv6_loopback_bind() {
    if TcpListener::bind("[::1]:0").is_err() {
        eprintln!("skipped: no IPv6 loopback");
        return;
    }
    let s = start_on("[::1]", "[::1]", &[], &[]);
    let host = format!("[::1]:{}", s.port);
    assert_eq!(s.get_host(&host).status, 200);
    let line = s.proc.url_line();
    assert!(line.contains(&format!("devUrl=http://{host}#devToken=")), "{line}");
}

// 12, 13 and the specific-address bind.

#[test]
fn non_loopback_address_needs_the_flag() {
    for ip in ["0.0.0.0", "[::]", "192.0.2.1"] {
        let tmp = TempDir::new();
        let data = tmp.0.join("data");
        // The port is taken, so reaching the bind would report that instead.
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("{ip}:{}", holder.local_addr().unwrap().port());
        let mut p = Proc::spawn(
            &tmp.0,
            &[],
            &[
                ("AEGIS_DEV_ADDR", &addr),
                ("AEGIS_DEV_DATA", data.to_str().unwrap()),
            ],
        );
        assert!(!p.exit().success(), "{ip}");
        let err = text(&p.stderr);
        assert!(err.contains("--allow-non-loopback"), "{ip}: {err}");
        assert!(!data.exists(), "{ip}: data directory created");
        assert!(!text(&p.stdout).contains("devToken"), "{ip}");
    }
}

#[test]
fn flag_allows_the_unspecified_address_with_loopback_hosts_only() {
    let s = start_on("0.0.0.0", "127.0.0.1", &["--allow-non-loopback"], &[]);
    let p = s.port;
    assert_eq!(s.get_host(&format!("localhost:{p}")).status, 200);
    assert_eq!(s.get_host(&format!("127.0.0.1:{p}")).status, 200);
    assert_refused(&s.get_host(&format!("example.com:{p}")), "example.com");
    assert_refused(&s.get_host(&format!("0.0.0.0:{p}")), "0.0.0.0");
    assert_refused(&s.get("/health", &[("Origin", "http://example.com")]), "origin");
    let token = s.proc.token();
    assert_eq!(s.post(&[], &status_request()).status, 401);
    assert_status_response(&s.post(&[("X-Aegis-Dev-Token", &token)], &status_request()));
}

#[test]
fn flag_with_a_specific_address_accepts_that_address_as_host() {
    // Connecting a UDP socket picks the outgoing interface and sends nothing.
    let ip = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.0.2.1:9").and_then(|()| s.local_addr()))
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified());
    let Some(ip) = ip else {
        eprintln!("skipped: no non-loopback address");
        return;
    };
    let ip = ip.to_string();
    let s = start_on(&ip, &ip, &["--allow-non-loopback"], &[]);
    let p = s.port;
    assert_eq!(s.get_host(&format!("{ip}:{p}")).status, 200);
    assert_eq!(s.get_host(&format!("localhost:{p}")).status, 200);
    assert_refused(&s.get_host(&format!("example.com:{p}")), "example.com");
    let origin = format!("http://{ip}:5173");
    assert_refused(&s.get("/health", &[("Origin", &origin)]), "origin");
}

#[test]
fn flag_with_loopback_has_no_effect() {
    let s = start_on("127.0.0.1", "127.0.0.1", &["--allow-non-loopback"], &[]);
    assert_eq!(s.get("/health", &[]).status, 200);
    assert_refused(&s.get_host("example.com"), "host");
}

// 14 and startup failures.

#[test]
fn unknown_argument_exits_with_status_2() {
    for args in [
        &["--nope"][..],
        &["--allow-non-loopback", "extra"][..],
        &["--allow-non-loopback=1"][..],
    ] {
        let tmp = TempDir::new();
        let data = tmp.0.join("data");
        let mut p = Proc::spawn(
            &tmp.0,
            args,
            &[
                ("AEGIS_DEV_PORT", "0"),
                ("AEGIS_DEV_DATA", data.to_str().unwrap()),
            ],
        );
        assert_eq!(p.exit().code(), Some(2), "{args:?}");
        let err = text(&p.stderr);
        assert!(err.contains("usage"), "{err}");
        assert!(!data.exists(), "{args:?}");
    }
}

#[test]
fn address_in_use_exits_with_status_1_and_prints_no_url() {
    let tmp = TempDir::new();
    let holder = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = holder.local_addr().unwrap().port().to_string();
    let data = tmp.0.join("data");
    let mut p = Proc::spawn(
        &tmp.0,
        &[],
        &[
            ("AEGIS_DEV_PORT", &port),
            ("AEGIS_DEV_DATA", data.to_str().unwrap()),
        ],
    );
    assert_eq!(p.exit().code(), Some(1));
    assert!(text(&p.stderr).contains("already in use"));
    assert!(!text(&p.stdout).contains("devToken"));
}

#[test]
fn help_page_points_to_the_printed_url() {
    let s = start();
    let body = String::from_utf8(s.get("/", &[]).body).unwrap();
    assert!(!body.contains("?mode=dev"), "{body}");
    assert!(body.to_lowercase().contains("printed"), "{body}");
    s.proc.url_line();
    assert_eq!(
        text(&s.proc.stdout).matches("?mode=dev").count(),
        1,
        "only the printed URL"
    );
}

// 15.

#[cfg(unix)]
mod data_dir {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn run(home: &Path, data: Option<&Path>) -> Proc {
        let mut env = vec![("AEGIS_DEV_PORT", "0")];
        if let Some(d) = data {
            env.push(("AEGIS_DEV_DATA", d.to_str().unwrap()));
        }
        let p = Proc::spawn(home, &[], &env);
        p.url_line();
        p
    }

    #[test]
    fn missing_directory_and_parents_are_created_private() {
        let tmp = TempDir::new();
        let leaf = tmp.0.join("a/b/data");
        let _p = run(&tmp.0, Some(&leaf));
        for dir in [tmp.0.join("a"), tmp.0.join("a/b"), leaf] {
            assert_eq!(mode(&dir), 0o700, "{}", dir.display());
        }
    }

    #[test]
    fn default_directory_is_created_private() {
        let tmp = TempDir::new();
        let _p = run(&tmp.0, None);
        assert_eq!(mode(&tmp.0.join(".local/share/aegis-dev")), 0o700);
    }

    #[test]
    fn existing_directory_keeps_its_mode_and_is_warned_about() {
        for (set, warns) in [(0o755, true), (0o750, true), (0o701, true), (0o700, false)] {
            let tmp = TempDir::new();
            let data = tmp.0.join("data");
            std::fs::create_dir(&data).unwrap();
            std::fs::set_permissions(&data, std::fs::Permissions::from_mode(set)).unwrap();
            let p = run(&tmp.0, Some(&data));
            assert_eq!(mode(&data), set);
            let out = text(&p.stdout);
            assert_eq!(out.contains("chmod 700"), warns, "{set:o}: {out}");
            if warns {
                assert!(out.contains("WARN"), "{out}");
                assert!(out.contains(data.to_str().unwrap()), "{out}");
            }
        }
    }

    #[test]
    fn creation_failure_ends_the_process() {
        let tmp = TempDir::new();
        let file = tmp.0.join("file");
        std::fs::write(&file, b"x").unwrap();
        let data = file.join("data");
        let mut p = Proc::spawn(
            &tmp.0,
            &[],
            &[
                ("AEGIS_DEV_PORT", "0"),
                ("AEGIS_DEV_DATA", data.to_str().unwrap()),
            ],
        );
        assert!(!p.exit().success());
        assert!(text(&p.stderr).contains("data dir"));
    }
}
